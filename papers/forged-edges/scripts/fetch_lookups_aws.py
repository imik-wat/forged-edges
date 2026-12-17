#!/usr/bin/env python3
"""Second pass over the AWS dataset for Ethereum (E18, design `docs/EXPERIMENT_ETHEREUM.md`,
section 4.2): the receipts that `approval_attribution.py` reads and the registry Transfer logs that
`forged_senders.py` reads.

Why
---
On the rollups the receipts came from public endpoints and the Transfer logs from the HyperSync
Transfer corpus. For Ethereum the design takes both from the dataset of the Approval pull
(`fetch_approvals_aws.py`), because public endpoints cannot serve the whole history at the needed
speed. What is read is fixed by a plan that `approval_attribution.py --plan-out` writes without
asking any endpoint: the transactions whose receipts the attribution reads (with their blocks) and
the owners and spenders of the candidate pairs without a registry-positive record.

Steps (each resumable, each loud)
---------------------------------
``days``       For every UTC day of the window: the day's block headers (checked as in the Approval
               pull, and equal to that pull's record of the day), its logs and, when a transaction
               of the plan lies in the day, its transactions. Writes `day_<date>/receipts.jsonl`,
               `day_<date>/transfers.parquet` and `day_<date>/_DAY.json` through a `.partial`
               rename. A day written for another plan is done again.
``audit``      For a fixed random sample of days, ask public endpoints for the Transfer logs of the
               registry tokens in short block ranges (two around selected rows of the day, one at
               random), apply the same selection and compare with the day files, every field.
``receipts``   Write the receipt cache of the chain: one line per transaction of the plan, in the
               plan's order. Refuses if the cache file exists, or if a transaction of the plan has
               no receipt or more than one.
``transfers``  Assemble the Transfer days into chunks on the grid of the Approval chunks, in the
               layout of the rollup Transfer corpus, and write `_CHAIN_DONE` when all are placed.
               Refuses without a passed audit or when the days do not tile the window.

Receipts
--------
A receipt is built in the JSON form of `eth_getTransactionReceipt` (transaction hash, block hash and
number, transaction index, sender, target, status, type, and every log of the transaction in
log-index order) and reduced by `approval_attribution.reduce_receipt`, so the cache holds exactly
what the attribution caches for a receipt from an endpoint (sender, Transfer and Approval logs of
the ERC-20 form). Each line names the dataset as its endpoint; the attribution's audit then asks a
fixed random sample again from public endpoints and stops on a difference. Checks: the
transaction occurs once in its day, in the block the plan gives and with that block's canonical
hash; every log of it carries the same block, block hash, timestamp and transaction index; log
indices occur once; at least one of its logs has the Approval topic.

Selection of Transfer logs
--------------------------
A log is kept when its first topic is the Transfer signature, it has at least three topics, its
emitter is a registry token, its data is one 32-byte word, and its second topic is the padded
address of an owner or a spender of the plan or its third topic the padded address of an owner.
`forged_senders.py` selects the logs whose second topic is an owner or spender of a forged record
or whose third topic is an owner of one, among the same tokens and data form; forged records are
records of the plan's pairs, so the kept rows hold every row it selects, and it applies its own
selection to them. Only its count of rows read differs from a full corpus.

Inputs: the plan (JSON); the AWS dataset (network, anonymous); the day records of the Approval
pull; the registry of the chain (`edge_provenance.load_token_sets`); public endpoints for the audit.
Outputs: day files under `--days-dir`; the receipt cache under `--cache-dir`; Transfer chunks under
`--transfers-dir`/<chain>. Never the HyperSync corpus `data/raw/hypersync`, which belongs to
another study.
Side effects: network reads; files written only under those directories.
Complexity: one pass over the logs table of the window and over the transactions of the days that
hold a transaction of the plan; memory of the plan's account sets per worker plus one batch.
Failure modes: a failed check raises; a day that fails is listed and the run exits 1 after the
other days; network errors are retried by the S3 client.
Limitations: the dataset may be wrong in a way consistent across its tables; the audits against
public endpoints (this one, the Approval audit and the receipt audit) are the checks of that.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import random
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
for p in (str(HERE), str(HERE.parents[2] / "analysis")):
    if p not in sys.path:
        sys.path.insert(0, p)

import fetch_approvals_aws as fa  # noqa: E402

TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
WORD_HEXLEN = 2 + 64                    # one 32-byte word of data, as forged_senders requires
DEFAULT_DAYS_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/eth_aws/lookup_days")
DEFAULT_TRANSFERS_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/eth_aws/transfers")
DEFAULT_CACHE_DIR = HERE.parent / "data" / "receipts"
DEFAULT_RESULTS_DIR = fa.REPO / "results"
LOG_COLUMNS = fa.LOG_COLUMNS + ["transaction_index"]
TX_COLUMNS = ["hash", "from_address", "to_address", "block_number", "block_hash",
              "transaction_index", "receipt_status", "transaction_type"]
RECEIPTS_FILE = "receipts.jsonl"
TRANSFERS_FILE = "transfers.parquet"
DAY_META = "_DAY.json"
AUDIT_FILE = "_AUDIT.json"
# Audit (operational, design section 7)
AUDIT_SEED = 19
AUDIT_DAYS = 40
AUDIT_BLOCKS = 20
AUDIT_AROUND_ROWS = 2                   # ranges per day that begin at a selected row
AUDIT_RANDOM = 1                        # ranges per day drawn at random
AUDIT_MIN_RANGES = 100
AUDIT_MIN_ROWS = 50                     # fewer selected rows compared than this fails the audit


# ================================================================================================
# Plan
# ================================================================================================
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def padded(address: str) -> str:
    """An address as a 32-byte topic, lower case (as `forged_senders.padded`)."""
    a = address.lower()
    if not fa.HEX_ADDRESS.match(a):
        raise ValueError(f"not an address: {address!r}")
    return "0x" + "0" * 24 + a[2:]


def load_plan(path: Path, chain: str, end_block: int) -> dict:
    """The plan, checked: its chain, its window from block 0 to `end_block`, lookups as
    [hash, block] pairs with each hash once, and address lists. Adds `sha256` (of the file)."""
    raw = Path(path).read_bytes()
    p = json.loads(raw)
    if p.get("chain") != chain:
        raise ValueError(f"the plan is for {p.get('chain')!r}, not {chain!r}")
    if list(p.get("window", [])) != [0, end_block + 1]:
        raise ValueError(f"the plan's window {p.get('window')} is not [0, {end_block + 1}]")
    seen = set()
    for item in p["lookups"]:
        h, b = item
        if not (isinstance(h, str) and fa.HEX_WORD.match(h)) or not isinstance(b, int) or b < 0:
            raise ValueError(f"malformed lookup {item!r}")
        if h in seen:
            raise ValueError(f"transaction {h} twice in the plan")
        seen.add(h)
    for key in ("owners", "spenders"):
        for a in p[key]:
            padded(a)
    p["sha256"] = sha256_bytes(raw)
    return p


def lookups_by_day(lookups: list, metas: dict[str, dict]) -> dict[str, dict[str, int]]:
    """{day: {hash: block}} by the block ranges of the Approval pull's day records. Raises if a
    block lies in no day."""
    spans = sorted((m["first_block"], m["last_block"], d) for d, m in metas.items())
    starts = [s[0] for s in spans]
    out: dict[str, dict[str, int]] = {}
    for h, b in lookups:
        i = bisect.bisect_right(starts, b) - 1
        if i < 0 or not spans[i][0] <= b <= spans[i][1]:
            raise ValueError(f"block {b} of transaction {h} lies in no day of the window")
        out.setdefault(spans[i][2], {})[h] = b
    return out


# ================================================================================================
# One day
# ================================================================================================
_W: dict = {}


def init_worker(registry: list[str], owners: list[str], spenders: list[str]) -> None:
    """Selection sets of a worker: registry tokens, sender topics (owners and spenders) and
    recipient topics (owners)."""
    _W["registry"] = sorted({t.lower() for t in registry})
    _W["from"] = {padded(a) for a in owners} | {padded(a) for a in spenders}
    _W["to"] = {padded(a) for a in owners}


def check_log(day: str, headers: dict, block: int, bhash: str, secs: int, idx, address, txh,
              data, topics, what: str, bloom_cache: dict) -> None:
    """The checks of the Approval pull for one log: a block of the day, its canonical hash and
    timestamp, a log index, the hexadecimal forms, the emitter and the topics in the bloom."""
    if block not in headers:
        raise ValueError(f"{day}: {what} in block {block}, which is not a block of the day")
    h, _, ts, bloom = headers[block]
    if bhash != h:
        raise ValueError(f"{day}: {what} of block {block} carries another block hash")
    if secs != ts:
        raise ValueError(f"{day}: {what} of block {block} has another timestamp")
    if idx is None or idx < 0:
        raise ValueError(f"{day}: {what} of block {block} without a log index")
    if not (isinstance(address, str) and fa.HEX_ADDRESS.match(address)
            and isinstance(txh, str) and fa.HEX_WORD.match(txh)
            and isinstance(data, str) and fa.HEX_DATA.match(data)
            and all(isinstance(t, str) and fa.HEX_WORD.match(t) for t in topics)):
        raise ValueError(f"{day}: {what} {block}/{idx} has a field in another form")
    for item in [address] + list(topics):
        if not fa.in_bloom(bloom, item, bloom_cache):
            raise ValueError(f"{day}: {what} {block}/{idx}: {item} is not in the bloom of its block")


def scan_logs(table, headers: dict, day: str, want: set, bloom_cache: dict
              ) -> tuple[dict[str, list[dict]], list[tuple]]:
    """From one Arrow table of logs (LOG_COLUMNS): the logs of the transactions in `want`
    ({hash: [log]}) and the selected Transfer rows (as the Approval day rows: block, log index,
    transaction hash, emitter, data, topic0, topic1, topic2, Unix seconds)."""
    import pyarrow as pa
    import pyarrow.compute as pc

    tx_logs: dict[str, list[dict]] = {}
    if want and table.num_rows:
        part = table.filter(pc.is_in(table["transaction_hash"],
                                     value_set=pa.array(sorted(want), pa.string())))
        cols = {c: part[c].to_pylist() for c in LOG_COLUMNS if c != "block_timestamp"}
        cols["block_timestamp"] = fa.epoch_seconds(part["block_timestamp"])
        for i in range(part.num_rows):
            g = {c: cols[c][i] for c in cols}
            check_log(day, headers, g["block_number"], g["block_hash"], g["block_timestamp"],
                      g["log_index"], g["address"], g["transaction_hash"], g["data"], g["topics"],
                      "log of a planned transaction", bloom_cache)
            tx_logs.setdefault(g["transaction_hash"], []).append(g)
    rows = []
    t = table.filter(pc.greater_equal(pc.list_value_length(table["topics"]), 3))
    if t.num_rows:
        t = t.filter(pc.equal(pc.list_element(t["topics"], 0), TRANSFER_TOPIC0))
    if t.num_rows:
        t = t.filter(pc.and_(pc.is_in(t["address"], value_set=pa.array(_W["registry"], pa.string())),
                             pc.equal(pc.utf8_length(t["data"]), WORD_HEXLEN)))
    if t.num_rows:
        t1 = pc.list_element(t["topics"], 1).to_pylist()
        t2 = pc.list_element(t["topics"], 2).to_pylist()
        hit = [i for i in range(t.num_rows) if t1[i] in _W["from"] or t2[i] in _W["to"]]
        if hit:
            s = t.take(pa.array(hit, pa.int64()))
            cols = {c: s[c].to_pylist() for c in LOG_COLUMNS if c != "block_timestamp"}
            secs = fa.epoch_seconds(s["block_timestamp"])
            for i in range(s.num_rows):
                topics = cols["topics"][i]
                check_log(day, headers, cols["block_number"][i], cols["block_hash"][i], secs[i],
                          cols["log_index"][i], cols["address"][i], cols["transaction_hash"][i],
                          cols["data"][i], topics[:3], "Transfer log", bloom_cache)
                rows.append((cols["block_number"][i], cols["log_index"][i],
                             cols["transaction_hash"][i], cols["address"][i], cols["data"][i],
                             topics[0], topics[1], topics[2], secs[i]))
    return tx_logs, rows


def build_receipt(tx: dict, logs: list[dict], day: str) -> dict:
    """The receipt of one transaction in the JSON form of `eth_getTransactionReceipt`. `tx`: its
    row of the transactions table; `logs`: its logs from the logs table. Raises when a log
    belongs to another block or position, or a log index occurs twice."""
    h, block, bhash, ti = tx["hash"], tx["block_number"], tx["block_hash"], tx["transaction_index"]
    logs = sorted(logs, key=lambda g: g["log_index"])
    for a, b in zip(logs, logs[1:]):
        if a["log_index"] == b["log_index"]:
            raise ValueError(f"{day}: transaction {h} has log index {a['log_index']} twice")
    for g in logs:
        if (g["block_number"], g["block_hash"], g["transaction_index"]) != (block, bhash, ti):
            raise ValueError(f"{day}: a log of transaction {h} names another block or position")
    if not any(g["topics"] and g["topics"][0] == fa.APPROVAL_TOPIC0 for g in logs):
        raise ValueError(f"{day}: transaction {h} of the plan has no Approval log")
    for k in ("from_address",):
        if not (isinstance(tx[k], str) and fa.HEX_ADDRESS.match(tx[k])):
            raise ValueError(f"{day}: transaction {h} has a malformed sender")
    return {"transactionHash": h, "blockHash": bhash, "blockNumber": hex(block),
            "transactionIndex": hex(ti), "from": tx["from_address"], "to": tx["to_address"],
            "status": None if tx["receipt_status"] is None else hex(tx["receipt_status"]),
            "type": None if tx["transaction_type"] is None else hex(tx["transaction_type"]),
            "logs": [{"address": g["address"], "topics": list(g["topics"]), "data": g["data"],
                      "blockNumber": hex(block), "blockHash": bhash, "transactionHash": h,
                      "transactionIndex": hex(ti), "logIndex": hex(g["log_index"]),
                      "removed": False} for g in logs]}


def read_transactions(source, day: str, want: dict[str, int], headers: dict) -> tuple[dict, list]:
    """{hash: row} of the planned transactions of `day`, checked against the plan's block and the
    canonical block hash; raises if one is missing or occurs twice."""
    import pyarrow as pa
    import pyarrow.compute as pc

    files = source.files("transactions", day)
    if not files:
        raise fa.MissingPartition(f"{day}: no transactions partition, but the plan has "
                                  f"{len(want)} transactions in it")
    found: dict[str, dict] = {}
    value_set = pa.array(sorted(want), pa.string())
    for f in files:
        for table in source.batches(f["path"], TX_COLUMNS):
            part = table.filter(pc.is_in(table["hash"], value_set=value_set))
            for r in part.to_pylist():
                if r["hash"] in found:
                    raise ValueError(f"{day}: transaction {r['hash']} listed twice")
                found[r["hash"]] = r
    for h, b in want.items():
        r = found.get(h)
        if r is None:
            raise ValueError(f"{day}: transaction {h} of the plan is not in the transactions table")
        if r["block_number"] != b:
            raise ValueError(f"{day}: transaction {h} is in block {r['block_number']}, the plan "
                             f"says {b}")
        if r["block_hash"] != headers[b][0]:
            raise ValueError(f"{day}: transaction {h} carries another block hash")
    return found, files


def day_dir(days_dir: Path, day: str) -> Path:
    return Path(days_dir) / f"day_{day}"


def day_complete(days_dir: Path, day: str, plan_sha256: str) -> bool:
    d = day_dir(days_dir, day)
    if not ((d / DAY_META).exists() and (d / RECEIPTS_FILE).exists()
            and (d / TRANSFERS_FILE).exists()):
        return False
    return json.loads((d / DAY_META).read_text()).get("plan_sha256") == plan_sha256


def process_day(day: str, days_dir: str, approval_meta: dict, want: dict[str, int],
                plan_sha256: str, source=None) -> dict:
    """Read, check and write one day; returns its `_DAY.json` record. Needs `init_worker`."""
    import pyarrow.parquet as pq
    import approval_attribution as aa

    t0 = time.time()
    source = source or fa.S3Source()
    headers, block_files = fa.read_headers(source, day)
    first, last = fa.check_headers(day, headers)
    same = (first, last, headers[first][1], headers[last][0]) == (
        approval_meta["first_block"], approval_meta["last_block"],
        approval_meta["first_parent_hash"], approval_meta["last_hash"])
    if not same:
        raise ValueError(f"{day}: the headers differ from the Approval pull's record of the day")
    log_files = source.files("logs", day)
    if not log_files and any(any(h[3]) for h in headers.values()):
        raise fa.MissingPartition(f"{day}: no logs partition, but a block of the day has logs")
    tx_logs: dict[str, list[dict]] = {}
    rows, read, cache = [], 0, {}
    for f in log_files:
        for table in source.batches(f["path"], LOG_COLUMNS):
            read += table.num_rows
            got, sel = scan_logs(table, headers, day, set(want), cache)
            for h, gs in got.items():
                tx_logs.setdefault(h, []).extend(gs)
            rows.extend(sel)
    rows = fa.sort_unique(rows, day)
    receipts, tx_files, status = [], [], {}
    if want:
        txs, tx_files = read_transactions(source, day, want, headers)
        for h in sorted(want):
            rec = build_receipt(txs[h], tx_logs.get(h, []), day)
            status[rec["status"]] = status.get(rec["status"], 0) + 1
            receipts.append({"tx": h, "endpoint": fa.DATASET, "receipt": aa.reduce_receipt(rec)})
    out = day_dir(Path(days_dir), day)
    tmp = out.with_name(out.name + ".partial")
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    with (tmp / RECEIPTS_FILE).open("w", encoding="utf-8") as fh:
        for line in receipts:
            fh.write(json.dumps(line, separators=(",", ":")) + "\n")
    pq.write_table(fa.rows_table(rows), tmp / TRANSFERS_FILE, compression="snappy")
    meta = {"day": day, "source": "aws-public-blockchain", "dataset": fa.DATASET,
            "plan_sha256": plan_sha256, "first_block": first, "last_block": last,
            "first_parent_hash": headers[first][1], "last_hash": headers[last][0],
            "logs_partition": bool(log_files), "logs_read": read,
            "planned_transactions": len(want), "receipts": len(receipts),
            "receipt_status": {str(k): v for k, v in sorted(status.items(), key=str)},
            "transfer_rows": len(rows),
            "receipts_sha256": fa.sha256_file(tmp / RECEIPTS_FILE),
            "transfers_sha256": fa.sha256_file(tmp / TRANSFERS_FILE),
            "source_files": {"blocks": block_files, "logs": log_files, "transactions": tx_files},
            "script_sha256": script_hash(), "seconds": round(time.time() - t0, 1),
            "pulled_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (tmp / DAY_META).write_text(json.dumps(meta, indent=1) + "\n")
    if out.exists():
        shutil.rmtree(out)
    os.replace(tmp, out)
    return meta


def script_hash() -> str:
    return sha256_bytes(Path(__file__).read_bytes())


def _process_day_worker(day, days_dir, approval_meta, want, plan_sha256):
    return process_day(day, days_dir, approval_meta, want, plan_sha256)


def run_days(days: list[str], days_dir: Path, approval_metas: dict[str, dict],
             by_day: dict[str, dict[str, int]], plan_sha256: str, init_args: tuple, workers: int,
             log=print, work=_process_day_worker) -> int:
    """Process every day of `days` not complete for this plan; returns the number that failed."""
    todo = [d for d in days if not day_complete(days_dir, d, plan_sha256)]
    log(f"{len(days) - len(todo)} of {len(days)} days on disk for this plan, {len(todo)} to read")
    failed = []
    with ProcessPoolExecutor(max_workers=workers, initializer=init_worker,
                             initargs=init_args) as pool:
        futures = {pool.submit(work, d, str(days_dir), approval_metas[d], by_day.get(d, {}),
                               plan_sha256): d for d in todo}
        for fut in as_completed(futures):
            d = futures[fut]
            try:
                m = fut.result()
                log(f"{d}: {m['logs_read']:,} logs, {m['receipts']:,} receipts, "
                    f"{m['transfer_rows']:,} Transfer rows, {m['seconds']} s")
            except Exception as e:                      # listed, the run goes on, exit status 1
                failed.append(d)
                log(f"{d}: FAILED: {type(e).__name__}: {e}")
    if failed:
        log(f"{len(failed)} days failed: {', '.join(sorted(failed))}")
    return len(failed)


# ================================================================================================
# Audit of the Transfer selection
# ================================================================================================
def selected(logs: list[dict]) -> list[dict]:
    """The logs of an `eth_getLogs` answer that the selection keeps (needs `init_worker`)."""
    out = []
    for g in logs:
        t = [x.lower() for x in g["topics"]]
        if (len(t) >= 3 and t[0] == TRANSFER_TOPIC0 and g["address"].lower() in _W["registry"]
                and len(g["data"]) == WORD_HEXLEN and (t[1] in _W["from"] or t[2] in _W["to"])):
            out.append(g)
    return out


def disk_rows(days_dir: Path, day: str, lo: int, hi: int) -> set[tuple]:
    import pyarrow.parquet as pq
    t = pq.read_table(day_dir(days_dir, day) / TRANSFERS_FILE)
    return {(r["block_number"], r["log_index"], r["transaction_hash"], r["address"], r["data"],
             r["topic0"], r["topic1"], r["topic2"]) for r in t.to_pylist()
            if lo <= r["block_number"] < hi}


def audit_plan(days_dir: Path, days: list[str], metas: dict[str, dict], seed: int = AUDIT_SEED,
               n_days: int = AUDIT_DAYS, width: int = AUDIT_BLOCKS) -> list[tuple[str, int, int]]:
    """(day, lo, hi) ranges: `n_days` days with a logs partition drawn by the seed; in each,
    AUDIT_AROUND_ROWS ranges that begin at the block of a selected row drawn by the seed (when the
    day has rows) and AUDIT_RANDOM ranges drawn at random."""
    import pyarrow.parquet as pq
    rng = random.Random(seed)
    pool = sorted(d for d in days if metas[d]["logs_partition"])
    out = []
    for d in sorted(rng.sample(pool, min(n_days, len(pool)))):
        lo, hi = metas[d]["first_block"], metas[d]["last_block"] + 1
        blocks = sorted(set(pq.read_table(day_dir(days_dir, d) / TRANSFERS_FILE,
                                          columns=["block_number"])["block_number"].to_pylist()))
        starts = [rng.choice(blocks) for _ in range(AUDIT_AROUND_ROWS)] if blocks else []
        starts += [rng.randrange(lo, max(lo + 1, hi - width + 1)) for _ in range(AUDIT_RANDOM)]
        out += [(d, s, min(s + width, hi)) for s in starts]
    return out


def run_audit(days_dir: Path, days: list[str], get_logs, endpoints: list[str], log=print) -> dict:
    """Compare the sampled ranges with `get_logs(url, lo, hi_inclusive) -> list[dict]` (Transfer
    logs of the registry tokens) on the first endpoint that answers. Needs `init_worker`. Writes
    `_AUDIT.json` and returns it; raises RuntimeError on a difference or too little checked."""
    metas = {d: json.loads((day_dir(days_dir, d) / DAY_META).read_text()) for d in days}
    plans = {m["plan_sha256"] for m in metas.values()}
    if len(plans) != 1:
        raise RuntimeError(f"the days were written for {len(plans)} plans")
    checked = unavailable = compared = 0
    by_endpoint: dict[str, int] = {}
    for day, lo, hi in audit_plan(days_dir, days, metas):
        got, url = None, None
        for u in endpoints:
            try:
                got, url = get_logs(u, lo, hi - 1), u
                break
            except Exception as e:                          # next endpoint; counted if none answers
                log(f"audit: {u} [{lo}, {hi}): {type(e).__name__}: {str(e)[:120]}")
        if got is None:
            unavailable += 1
            continue
        theirs, ours = fa.rpc_rows(selected(got)), disk_rows(days_dir, day, lo, hi)
        if theirs != ours:
            raise RuntimeError(f"audit: {day} blocks [{lo:,}, {hi:,}) differ: {len(ours)} rows on "
                               f"disk, {len(theirs)} from {url}, {len(ours ^ theirs)} in only one")
        checked += 1
        compared += len(ours)
        by_endpoint[url] = by_endpoint.get(url, 0) + 1
    if checked < AUDIT_MIN_RANGES or compared < AUDIT_MIN_ROWS:
        raise RuntimeError(f"audit: {checked} ranges and {compared} rows checked ({unavailable} "
                           f"ranges unavailable); at least {AUDIT_MIN_RANGES} and "
                           f"{AUDIT_MIN_ROWS} are needed")
    rec = {"seed": AUDIT_SEED, "days": AUDIT_DAYS, "blocks_per_range": AUDIT_BLOCKS,
           "ranges_around_rows_per_day": AUDIT_AROUND_ROWS, "random_ranges_per_day": AUDIT_RANDOM,
           "ranges_checked": checked, "ranges_unavailable": unavailable,
           "rows_compared": compared, "differences": 0, "by_endpoint": by_endpoint,
           "plan_sha256": plans.pop(), "script_sha256": script_hash(),
           "audited_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (Path(days_dir) / AUDIT_FILE).write_text(json.dumps(rec, indent=1) + "\n")
    return rec


def http_get_transfer_logs(url: str, lo: int, hi: int, tokens: list[str],
                           timeout: float = 60.0) -> list[dict]:
    """`eth_getLogs` for the Transfer topic of `tokens` over blocks lo..hi (both included)."""
    import urllib.request
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getLogs",
                       "params": [{"fromBlock": hex(lo), "toBlock": hex(hi), "address": tokens,
                                   "topics": [TRANSFER_TOPIC0]}]}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json",
                                                          "User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(f"{url}: {out['error']}")
    return out["result"]


# ================================================================================================
# Assembly
# ================================================================================================
def complete_metas(days_dir: Path, days: list[str], plan_sha256: str) -> list[dict]:
    missing = [d for d in days if not day_complete(days_dir, d, plan_sha256)]
    if missing:
        raise RuntimeError(f"{len(missing)} days not on disk for this plan, first {missing[0]}")
    return [json.loads((day_dir(days_dir, d) / DAY_META).read_text()) for d in days]


def write_receipts(days_dir: Path, days: list[str], plan: dict, cache_path: Path) -> int:
    """The receipt cache, in the plan's order; returns the number of lines. Refuses if the file
    exists or a transaction of the plan has no receipt or two."""
    if cache_path.exists():
        raise RuntimeError(f"{cache_path} exists; a cache of another source must not be mixed in")
    got: dict[str, str] = {}
    for m in complete_metas(days_dir, days, plan["sha256"]):
        path = day_dir(days_dir, m["day"]) / RECEIPTS_FILE
        if fa.sha256_file(path) != m["receipts_sha256"]:
            raise ValueError(f"day {m['day']}: receipts differ from their record")
        for line in path.read_text(encoding="utf-8").splitlines():
            h = json.loads(line)["tx"]
            if h in got:
                raise ValueError(f"transaction {h} has two receipts")
            got[h] = line
    want = [h for h, _ in plan["lookups"]]
    lost = [h for h in want if h not in got]
    if lost or len(got) != len(want):
        raise ValueError(f"{len(lost)} transactions of the plan without a receipt, "
                         f"{len(got) - len(want) + len(lost)} receipts not in the plan")
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cache_path.with_name(cache_path.name + ".partial")
    with tmp.open("w", encoding="utf-8") as fh:
        for h in want:
            fh.write(got[h] + "\n")
    os.replace(tmp, cache_path)
    return len(want)


def transfer_chunk_rows(days_dir: Path, metas: list[dict], c0: int, c1: int) -> tuple[list, list]:
    import pyarrow.parquet as pq
    rows, used = [], []
    for m in metas:
        if m["last_block"] < c0 or m["first_block"] >= c1:
            continue
        path = day_dir(days_dir, m["day"]) / TRANSFERS_FILE
        if fa.sha256_file(path) != m["transfers_sha256"]:
            raise ValueError(f"day {m['day']}: Transfer rows differ from their record")
        t = pq.read_table(path)
        for r in zip(*(t[c].to_pylist() for c in t.column_names)):
            if c0 <= r[0] < c1:
                rows.append(tuple(r))
        used.append({"day": m["day"], "transfers_sha256": m["transfers_sha256"]})
    return fa.sort_unique(rows, f"chunk [{c0}, {c1})"), used


def run_transfers(days_dir: Path, transfers_dir: Path, chain: str, days: list[str], plan: dict,
                  end_block: int, chunk_blocks: int = fa.CHUNK_BLOCKS, log=print) -> int:
    """Place every chunk of the grid that is not on disk; `_CHAIN_DONE` when all are. Returns the
    number placed. Refuses without a passed audit for this plan or a complete tiling."""
    audit_path = Path(days_dir) / AUDIT_FILE
    if not audit_path.exists():
        raise RuntimeError("no audit record: run the audit step first")
    audit = json.loads(audit_path.read_text())
    if (audit.get("differences") != 0 or audit.get("ranges_checked", 0) < AUDIT_MIN_RANGES
            or audit.get("plan_sha256") != plan["sha256"]):
        raise RuntimeError("the audit record does not show a passed audit of this plan")
    metas = complete_metas(days_dir, days, plan["sha256"])
    fa.check_tiling(metas)
    if max(m["last_block"] for m in metas) != end_block:
        raise ValueError(f"the days end at block {max(m['last_block'] for m in metas)}, "
                         f"not at {end_block}")
    out = Path(transfers_dir) / chain
    out.mkdir(parents=True, exist_ok=True)
    placed = 0
    for c0, c1 in fa.chunk_grid(end_block, chunk_blocks):
        target = out / fa.chunk_name(c0, c1)
        if (target / "_DONE").exists():
            continue
        if target.exists():
            raise RuntimeError(f"{target} exists without _DONE; remove it by hand after a look")
        t0 = time.time()
        rows, used = transfer_chunk_rows(Path(days_dir), metas, c0, c1)
        stage = out / (fa.chunk_name(c0, c1) + ".partial")
        if stage.exists():
            shutil.rmtree(stage)
        counts = fa.write_chunk(stage, rows)
        (stage / "_SOURCE.json").write_text(json.dumps({
            "source": "aws-public-blockchain", "endpoint": fa.DATASET, "chunk": [c0, c1],
            "content": "Transfer logs of registry tokens whose sender is an owner or spender of "
                       "the plan or whose recipient is an owner of the plan",
            "plan_sha256": plan["sha256"], **counts, "days": used,
            "audit": {k: audit[k] for k in ("ranges_checked", "ranges_unavailable",
                                            "rows_compared", "differences")},
            "seconds": round(time.time() - t0, 1), "script_sha256": script_hash(),
            "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, indent=1) + "\n")
        (stage / "_DONE").write_text("ok\n")
        os.replace(stage, target)
        placed += 1
        log(f"{fa.chunk_name(c0, c1)}: {counts['rows']:,} rows from {len(used)} days")
    if all((out / fa.chunk_name(c0, c1) / "_DONE").exists()
           for c0, c1 in fa.chunk_grid(end_block, chunk_blocks)):
        (out / "_CHAIN_DONE").write_text(f"0 {end_block + 1}\n")
    return placed


# ================================================================================================
# Command line
# ================================================================================================
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("step", choices=["days", "audit", "receipts", "transfers"])
    ap.add_argument("--plan", type=Path, required=True,
                    help="written by approval_attribution.py --plan-out")
    ap.add_argument("--chain", default="eth")
    ap.add_argument("--days-dir", type=Path, default=DEFAULT_DAYS_DIR)
    ap.add_argument("--approval-days-dir", type=Path, default=fa.DEFAULT_DAYS_DIR)
    ap.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    ap.add_argument("--transfers-dir", type=Path, default=DEFAULT_TRANSFERS_DIR)
    ap.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    ap.add_argument("--from-day", default=fa.FIRST_DAY)
    ap.add_argument("--to-day", default=fa.END_DAY)
    ap.add_argument("--workers", type=int, default=fa.DEFAULT_WORKERS)
    ap.add_argument("--endpoint", action="append", default=[],
                    help="public endpoint for the audit (repeat; asked in order)")
    a = ap.parse_args(argv)
    if Path(a.transfers_dir).resolve() == (fa.REPO / "data" / "raw" / "hypersync").resolve():
        ap.error("the HyperSync Transfer corpus belongs to another study; write elsewhere")
    import edge_provenance as ep
    plan = load_plan(a.plan, a.chain, fa.END_BLOCK)
    registry, _, _ = ep.load_token_sets(a.chain, a.results_dir)
    window = fa.days_between(fa.FIRST_DAY, fa.END_DAY)
    a.days_dir.mkdir(parents=True, exist_ok=True)
    if a.step == "days":
        missing = [d for d in window if not fa.day_complete(a.approval_days_dir, d)]
        if missing:
            raise SystemExit(f"{len(missing)} days of the Approval pull not on disk, "
                             f"first {missing[0]}")
        metas = {d: json.loads((fa.day_dir(a.approval_days_dir, d) / fa.DAY_META).read_text())
                 for d in window}
        by_day = lookups_by_day(plan["lookups"], metas)
        days = fa.days_between(a.from_day, a.to_day)
        init = (registry, plan["owners"], plan["spenders"])
        return 1 if run_days(days, a.days_dir, metas, by_day, plan["sha256"], init,
                             a.workers) else 0
    if a.step == "audit":
        if not a.endpoint:
            ap.error("the audit needs at least one --endpoint")
        init_worker(registry, plan["owners"], plan["spenders"])
        complete_metas(a.days_dir, window, plan["sha256"])
        rec = run_audit(a.days_dir, window,
                        lambda u, lo, hi: http_get_transfer_logs(u, lo, hi, sorted(registry)),
                        a.endpoint)
        print(json.dumps({k: rec[k] for k in ("ranges_checked", "ranges_unavailable",
                                              "rows_compared", "differences")}))
        return 0
    if a.step == "receipts":
        n = write_receipts(a.days_dir, window, plan, a.cache_dir / f"{a.chain}.jsonl")
        print(f"{n:,} receipts -> {a.cache_dir / f'{a.chain}.jsonl'}")
        return 0
    placed = run_transfers(a.days_dir, a.transfers_dir, a.chain, window, plan, fa.END_BLOCK)
    print(f"{placed} chunks placed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
