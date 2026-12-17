#!/usr/bin/env python3
"""Pull the Approval logs of Ethereum mainnet from the AWS public blockchain dataset into chunks
in the layout of the rollup pulls (E18, design `docs/EXPERIMENT_ETHEREUM.md`, section 4.2).

Why
---
E18 runs the unchanged scripts of the rollups on Ethereum. They read Approval logs from chunk
directories `<chain>/chunk_<from>_<to>/{logs.parquet, blocks.parquet, _SOURCE.json, _DONE}`
(`fetch_approvals.py`, `fetch_approvals_rpc.py`). Public JSON-RPC endpoints cannot serve the whole
history of Ethereum in the time available; the AWS dataset holds it as one Parquet partition per
UTC day (`s3://aws-public-blockchain/v1.0/eth/{blocks,logs}/date=YYYY-MM-DD/`), read anonymously.

Steps (each resumable, each loud)
---------------------------------
``days``    For every UTC day of the window, read the day's block headers and its logs (projected
            columns, streamed in batches), keep the logs whose first topic is the Approval
            signature, check them (below) and write `day_<date>/approvals.parquet` and
            `day_<date>/_DAY.json` under the staging directory. A day is written to a temporary
            directory and renamed when complete, so a stopped run leaves no partial day.
``audit``   For a fixed random sample of days, ask public endpoints for the Approval logs of a few
            short block ranges of each day and compare them with the day files, every field. Also
            ask for the Approval logs of the blocks before the first logs partition, which must be
            none. A difference, or an audit that checked fewer ranges than required, fails.
``chunks``  Assemble the days into the block grid in the layout of `fetch_approvals_rpc.py` and,
            when every chunk of the window is placed, write `_CHAIN_DONE`. Refuses without a
            passed audit, and refuses when the days do not tile the window.

Checks of a day (any failure raises; nothing is written for that day)
---------------------------------------------------------------------
* The headers form one run of consecutive block numbers, each linked to the previous one by its
  parent hash, with timestamps inside the day.
* A day without a logs partition is accepted only if the log bloom of every one of its blocks is
  empty (no block of that day has any log).
* Every Approval log lies in a block of the day, carries that block's hash (so it is a log of the
  canonical chain) and its timestamp, and has a key (block, log index) that occurs once.
* Every stored field has the lower-case hexadecimal form that the rollup chunks have.
* The emitter and every stored topic of an Approval log are set in the log bloom of its block's
  header. The bloom computation was checked on every block of 1 June 2017 (5,276 of 5,276 blooms
  rebuilt from the logs equal the header's).

Checks across days (step ``chunks``)
------------------------------------
* Consecutive days continue each other: the first block of a day follows the last block of the
  day before, and its parent hash is that block's hash. Block 1 has the genesis hash as parent.
* Rows of a chunk are strictly increasing in (block, log index); rows written equal rows read.

Format written
--------------
`logs.parquet` with the columns and types of `fetch_approvals_rpc._schemas` (log index, transaction
hash, block number, emitter, data, topic0, topic1, topic2); a log with four topics keeps the first
three, as in the rollup chunks. `blocks.parquet` lists the blocks with an Approval log and their
timestamps as hexadecimal Unix seconds. A chunk without Approval logs has no Parquet file.

Inputs: the AWS dataset (network, anonymous); public endpoints for the audit only.
Outputs: day files under `--days-dir` (external drive); chunks under `--out-dir`/<chain>.
Side effects: network reads; files written only under the two directories.
Complexity: one pass over the logs table of the window (about one to two terabytes); memory of
one batch of logs per worker plus the Approval rows of one day.
Failure modes: network errors are retried by the S3 client (standard retry strategy); a day that
fails is listed and the run exits 1 after the other days; a check that fails raises.
Limitations: the genesis block (number 0) is in no blocks partition; it has no transaction and
so no log. The dataset may itself be wrong in a way that is consistent across its tables; the
audit against public endpoints is the check of that.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import random
import re
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
for p in (str(HERE), str(REPO / "analysis")):
    if p not in sys.path:
        sys.path.insert(0, p)

APPROVAL_TOPIC0 = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
BUCKET = "aws-public-blockchain/v1.0/eth"
REGION = "us-east-2"
DATASET = "s3://aws-public-blockchain/v1.0/eth/"
GENESIS_HASH = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
FIRST_DAY = "2015-07-30"            # first blocks partition (blocks from number 1)
END_DAY = "2026-11-30"              # design 4.1: the last complete month before the design
END_BLOCK = 26_531_541              # last block of END_DAY (UTC), from the blocks partition
CHUNK_BLOCKS = 500_000              # the grid of the Base pull
BATCH_ROWS = 500_000
DEFAULT_WORKERS = 4
DEFAULT_DAYS_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/eth_aws/approval_days")
DEFAULT_OUT_DIR = REPO / "data" / "raw" / "hypersync_approvals"
LOG_COLUMNS = ["address", "topics", "data", "log_index", "transaction_hash", "block_number",
               "block_hash", "block_timestamp"]
BLOCK_COLUMNS = ["number", "hash", "parent_hash", "timestamp", "logs_bloom"]
DAY_FILE = "approvals.parquet"
DAY_META = "_DAY.json"
AUDIT_FILE = "_AUDIT.json"
# Audit (operational, design section 7): days drawn by the seed, ranges of a few blocks per day.
AUDIT_SEED = 18
AUDIT_DAYS = 40
AUDIT_RANGES_PER_DAY = 3
AUDIT_BLOCKS = 20
AUDIT_MIN_RANGES = 100              # fewer ranges checked than this fails the audit
AUDIT_PRE_LOGS_SPAN = 5_000         # blocks per request before the first logs partition

HEX_ADDRESS = re.compile(r"^0x[0-9a-f]{40}$")
HEX_WORD = re.compile(r"^0x[0-9a-f]{64}$")
HEX_DATA = re.compile(r"^0x(?:[0-9a-f]{2})*$")


class MissingPartition(RuntimeError):
    """A partition that the window needs is absent from the dataset."""


# ================================================================================================
# Pure helpers
# ================================================================================================
def bloom_bits(item_hex: str) -> tuple[tuple[int, int], ...]:
    """The three (byte index, bit mask) pairs that an address or topic sets in a 2048-bit log bloom
    (Ethereum yellow paper, M3:2048): the low 11 bits of the byte pairs 0-1, 2-3 and 4-5 of the
    item's Keccak-256, counted from the right of the big-endian bloom."""
    from Crypto.Hash import keccak
    h = keccak.new(digest_bits=256, data=bytes.fromhex(item_hex[2:])).digest()
    out = []
    for i in (0, 2, 4):
        idx = ((h[i] << 8) | h[i + 1]) & 2047
        out.append((255 - idx // 8, 1 << (idx % 8)))
    return tuple(out)


def in_bloom(bloom: bytes, item_hex: str, cache: dict | None = None) -> bool:
    """True if every bit that `item_hex` sets is set in `bloom` (256 bytes)."""
    bits = cache.get(item_hex) if cache is not None else None
    if bits is None:
        bits = bloom_bits(item_hex)
        if cache is not None:
            cache[item_hex] = bits
    return all(bloom[b] & m for b, m in bits)


def days_between(first: str, last: str) -> list[str]:
    """ISO dates from `first` to `last`, both included."""
    a, b = dt.date.fromisoformat(first), dt.date.fromisoformat(last)
    if b < a:
        raise ValueError(f"{last} is before {first}")
    return [(a + dt.timedelta(days=i)).isoformat() for i in range((b - a).days + 1)]


def chunk_grid(end_block: int, size: int = CHUNK_BLOCKS) -> list[tuple[int, int]]:
    """Chunks [c0, c1) of `size` blocks from block 0 to `end_block` included; the last is short."""
    if end_block < 0 or size <= 0:
        raise ValueError("end block and chunk size must be positive")
    return [(c0, min(c0 + size, end_block + 1)) for c0 in range(0, end_block + 1, size)]


def chunk_name(c0: int, c1: int) -> str:
    return f"chunk_{c0:012d}_{c1:012d}"


def check_headers(day: str, headers: dict[int, tuple[str, str, int, bytes]]) -> tuple[int, int]:
    """Raise unless the headers of `day` are consecutive, hash-linked and timed inside the day.
    `headers` maps number -> (hash, parent hash, Unix seconds, bloom). Returns (first, last)."""
    if not headers:
        raise MissingPartition(f"{day}: no block headers")
    first, last = min(headers), max(headers)
    if len(headers) != last - first + 1:
        raise ValueError(f"{day}: blocks {first}..{last} are not consecutive "
                         f"({len(headers)} headers)")
    for n in range(first + 1, last + 1):
        if headers[n][1] != headers[n - 1][0]:
            raise ValueError(f"{day}: block {n} does not name block {n - 1} as its parent")
    lo = int(dt.datetime.combine(dt.date.fromisoformat(day), dt.time(),
                                 tzinfo=dt.timezone.utc).timestamp())
    for n, (_, _, ts, _) in headers.items():
        if not lo <= ts < lo + 86_400:
            raise ValueError(f"{day}: block {n} has a timestamp outside the day")
    for n, (h, p, _, bloom) in headers.items():
        if not (HEX_WORD.match(h) and HEX_WORD.match(p)) or len(bloom) != 256:
            raise ValueError(f"{day}: block {n} has a malformed hash or bloom")
    return first, last


def approval_rows(table, headers: dict[int, tuple[str, str, int, bytes]], day: str,
                  bloom_cache: dict | None = None) -> tuple[list[tuple], int, int]:
    """Select and check the Approval logs of one Arrow table of logs (columns LOG_COLUMNS).

    Returns (rows, logs read, logs with more than three topics among the Approval logs); a row is
    (block, log index, transaction hash, emitter, data, topic0, topic1, topic2, Unix seconds).
    Raises ValueError on any failed check (see the module docstring)."""
    import pyarrow.compute as pc

    n_read = table.num_rows
    table = table.filter(pc.greater(pc.list_value_length(table["topics"]), 0))
    table = table.filter(pc.equal(pc.list_element(table["topics"], 0), APPROVAL_TOPIC0))
    rows, more = [], 0
    cols = {c: table[c].to_pylist() for c in LOG_COLUMNS if c != "block_timestamp"}
    cols["block_timestamp"] = epoch_seconds(table["block_timestamp"])
    for i in range(table.num_rows):
        block, idx = cols["block_number"][i], cols["log_index"][i]
        topics = cols["topics"][i]
        address, data, txh = cols["address"][i], cols["data"][i], cols["transaction_hash"][i]
        if block not in headers:
            raise ValueError(f"{day}: Approval log in block {block}, which is not a block of the day")
        bhash, _, ts, bloom = headers[block]
        if cols["block_hash"][i] != bhash:
            raise ValueError(f"{day}: Approval log of block {block} carries another block hash")
        secs = cols["block_timestamp"][i]
        if secs != ts:
            raise ValueError(f"{day}: Approval log of block {block} has another timestamp")
        if idx is None or idx < 0:
            raise ValueError(f"{day}: Approval log of block {block} without a log index")
        if not (isinstance(address, str) and HEX_ADDRESS.match(address)
                and isinstance(txh, str) and HEX_WORD.match(txh)
                and isinstance(data, str) and HEX_DATA.match(data)
                and all(isinstance(t, str) and HEX_WORD.match(t) for t in topics)):
            raise ValueError(f"{day}: Approval log {block}/{idx} has a field in another form")
        kept = topics[:3]
        for item in [address] + kept:
            if not in_bloom(bloom, item, bloom_cache):
                raise ValueError(f"{day}: Approval log {block}/{idx}: {item} is not in the bloom "
                                 f"of its block")
        if len(topics) > 3:
            more += 1
        rows.append((block, idx, txh, address, data, kept[0],
                     kept[1] if len(kept) > 1 else None, kept[2] if len(kept) > 2 else None, secs))
    return rows, n_read, more


def epoch_seconds(column) -> list[int]:
    """Unix seconds of an Arrow timestamp column, computed in Arrow (never through a naive Python
    datetime, which would be read as local time). The cast to seconds is safe, so a value with a
    fraction of a second raises."""
    import pyarrow as pa
    import pyarrow.compute as pc
    return pc.cast(pc.cast(column, pa.timestamp("s")), pa.int64()).to_pylist()


def sort_unique(rows: list[tuple], where: str) -> list[tuple]:
    """Rows sorted by (block, log index); raises ValueError if a key occurs twice."""
    rows = sorted(rows, key=lambda r: (r[0], r[1]))
    for a, b in zip(rows, rows[1:]):
        if (a[0], a[1]) == (b[0], b[1]):
            raise ValueError(f"{where}: log {a[0]}/{a[1]} occurs twice")
    return rows


def _day_schema():
    import pyarrow as pa
    return pa.schema([("block_number", pa.uint64()), ("log_index", pa.uint64()),
                      ("transaction_hash", pa.string()), ("address", pa.string()),
                      ("data", pa.string()), ("topic0", pa.string()), ("topic1", pa.string()),
                      ("topic2", pa.string()), ("timestamp", pa.int64())])


def rows_table(rows: list[tuple]):
    """Arrow table of day rows in `_day_schema`."""
    import pyarrow as pa
    schema = _day_schema()
    cols = list(zip(*rows)) if rows else [[] for _ in schema.names]
    return pa.table({name: pa.array(list(col), schema.field(name).type)
                     for name, col in zip(schema.names, cols)}, schema=schema)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def script_hash() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


# ================================================================================================
# Source
# ================================================================================================
class S3Source:
    """The AWS dataset: lists a day's files and reads them. Created inside each worker."""

    def __init__(self):
        import pyarrow.fs as pafs
        self.fs = pafs.S3FileSystem(anonymous=True, region=REGION, connect_timeout=30,
                                    request_timeout=180,
                                    retry_strategy=pafs.AwsStandardS3RetryStrategy(max_attempts=10))

    def files(self, table: str, day: str) -> list[dict]:
        import pyarrow.fs as pafs
        infos = self.fs.get_file_info(pafs.FileSelector(f"{BUCKET}/{table}/date={day}/",
                                                         allow_not_found=True))
        return [{"path": i.path, "size": i.size, "mtime": str(i.mtime)}
                for i in sorted(infos, key=lambda i: i.path) if i.path.endswith(".parquet")]

    def read(self, path: str, columns: list[str]):
        import pyarrow.parquet as pq
        return pq.read_table(self.fs.open_input_file(path), columns=columns)

    def batches(self, path: str, columns: list[str], batch_rows: int = BATCH_ROWS):
        import pyarrow as pa
        import pyarrow.parquet as pq
        pf = pq.ParquetFile(self.fs.open_input_file(path), pre_buffer=True)
        for batch in pf.iter_batches(batch_size=batch_rows, columns=columns):
            yield pa.Table.from_batches([batch])


def read_headers(source, day: str) -> tuple[dict, list[dict]]:
    """number -> (hash, parent hash, Unix seconds, bloom bytes) for `day`, and the files read."""
    files = source.files("blocks", day)
    if not files:
        raise MissingPartition(f"{day}: no blocks partition")
    headers: dict[int, tuple[str, str, int, bytes]] = {}
    for f in files:
        t = source.read(f["path"], BLOCK_COLUMNS)
        cols = [t[c].to_pylist() if c != "timestamp" else epoch_seconds(t[c])
                for c in BLOCK_COLUMNS]
        for n, h, p, secs, bl in zip(*cols):
            if n in headers:
                raise ValueError(f"{day}: block {n} listed twice")
            if not (isinstance(bl, str) and re.match(r"^0x[0-9a-f]{512}$", bl)):
                raise ValueError(f"{day}: block {n} has a malformed bloom")
            headers[n] = (h, p, secs, bytes.fromhex(bl[2:]))
    return headers, files


# ================================================================================================
# Step 1: days
# ================================================================================================
def day_dir(days_dir: Path, day: str) -> Path:
    return Path(days_dir) / f"day_{day}"


def day_complete(days_dir: Path, day: str) -> bool:
    d = day_dir(days_dir, day)
    return (d / DAY_META).exists() and (d / DAY_FILE).exists()


def pull_day(day: str, days_dir: str, source=None) -> dict:
    """Read, check and write one day; returns its `_DAY.json` record. Raises on any failed check."""
    t0 = time.time()
    source = source or S3Source()
    headers, block_files = read_headers(source, day)
    first, last = check_headers(day, headers)
    log_files = source.files("logs", day)
    if not log_files:
        if any(any(h[3]) for h in headers.values()):
            raise MissingPartition(f"{day}: no logs partition, but a block of the day has logs")
    rows, read, more, cache = [], 0, 0, {}
    for f in log_files:
        for table in source.batches(f["path"], LOG_COLUMNS):
            got, n, m = approval_rows(table, headers, day, cache)
            rows.extend(got)
            read += n
            more += m
    rows = sort_unique(rows, day)
    out = day_dir(Path(days_dir), day)
    tmp = out.with_name(out.name + ".partial")
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    import pyarrow.parquet as pq
    pq.write_table(rows_table(rows), tmp / DAY_FILE, compression="snappy")
    meta = {"day": day, "source": "aws-public-blockchain", "dataset": DATASET,
            "first_block": first, "last_block": last, "first_parent_hash": headers[first][1],
            "last_hash": headers[last][0], "blocks": last - first + 1,
            "logs_partition": bool(log_files), "logs_read": read, "approval_rows": len(rows),
            "approval_rows_with_four_topics": more,
            "approvals_sha256": sha256_file(tmp / DAY_FILE),
            "source_files": {"blocks": block_files, "logs": log_files},
            "script_sha256": script_hash(), "seconds": round(time.time() - t0, 1),
            "pulled_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (tmp / DAY_META).write_text(json.dumps(meta, indent=1) + "\n")
    if out.exists():
        shutil.rmtree(out)
    os.replace(tmp, out)
    return meta


def _pull_day_worker(day: str, days_dir: str) -> dict:
    return pull_day(day, days_dir)


def run_days(days: list[str], days_dir: Path, workers: int, log=print, pull=_pull_day_worker) -> int:
    """Pull every day of `days` that is not complete on disk; returns the number that failed."""
    todo = [d for d in days if not day_complete(days_dir, d)]
    log(f"{len(days) - len(todo)} of {len(days)} days on disk, {len(todo)} to pull")
    failed = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(pull, d, str(days_dir)): d for d in todo}
        for fut in as_completed(futures):
            d = futures[fut]
            try:
                m = fut.result()
                log(f"{d}: blocks {m['first_block']}..{m['last_block']}, {m['logs_read']:,} logs, "
                    f"{m['approval_rows']:,} Approval logs, {m['seconds']} s")
            except Exception as e:                      # listed, the run goes on, exit status 1
                failed.append(d)
                log(f"{d}: FAILED: {type(e).__name__}: {e}")
    if failed:
        log(f"{len(failed)} days failed: {', '.join(sorted(failed))}")
    return len(failed)


# ================================================================================================
# Step 2: audit against public endpoints
# ================================================================================================
def audit_plan(days: list[str], metas: dict[str, dict], seed: int = AUDIT_SEED,
               n_days: int = AUDIT_DAYS, per_day: int = AUDIT_RANGES_PER_DAY,
               width: int = AUDIT_BLOCKS) -> list[tuple[str, int, int]]:
    """(day, lo, hi) ranges [lo, hi) to audit: `n_days` days with a logs partition drawn by the
    seed, and `per_day` ranges of `width` blocks inside each, also drawn by the seed."""
    rng = random.Random(seed)
    pool = sorted(d for d in days if metas[d]["logs_partition"])
    chosen = sorted(rng.sample(pool, min(n_days, len(pool))))
    out = []
    for d in chosen:
        lo, hi = metas[d]["first_block"], metas[d]["last_block"] + 1
        for _ in range(per_day):
            s = rng.randrange(lo, max(lo + 1, hi - width + 1))
            out.append((d, s, min(s + width, hi)))
    return out


def rpc_rows(logs: list[dict]) -> set[tuple]:
    """The comparable form of `eth_getLogs` results: (block, log index, transaction hash, emitter,
    data, topic0, topic1, topic2), lower case, first three topics, removed logs refused."""
    out = set()
    for g in logs:
        if g.get("removed"):
            raise ValueError("endpoint returned a removed log")
        t = [x.lower() for x in g["topics"]][:3]
        out.add((int(g["blockNumber"], 16), int(g["logIndex"], 16), g["transactionHash"].lower(),
                 g["address"].lower(), g["data"].lower(), t[0] if t else None,
                 t[1] if len(t) > 1 else None, t[2] if len(t) > 2 else None))
    return out


def disk_rows(days_dir: Path, day: str, lo: int, hi: int) -> set[tuple]:
    """The same form for the rows of a day file in blocks [lo, hi)."""
    import pyarrow.parquet as pq
    t = pq.read_table(day_dir(days_dir, day) / DAY_FILE)
    out = set()
    for r in t.to_pylist():
        if lo <= r["block_number"] < hi:
            out.add((r["block_number"], r["log_index"], r["transaction_hash"], r["address"],
                     r["data"], r["topic0"], r["topic1"], r["topic2"]))
    return out


def run_audit(days_dir: Path, days: list[str], get_logs, endpoints: list[str],
              pre_logs_end: int | None, log=print) -> dict:
    """Compare sampled ranges with `get_logs(url, lo, hi_inclusive) -> list[dict]` (Approval topic
    only) on the first endpoint that answers; check that no Approval log precedes `pre_logs_end`
    (the first block of the first day with a logs partition). Writes `_AUDIT.json` beside the
    days and returns it. Raises RuntimeError on any difference or too few checked ranges."""
    metas = {d: json.loads((day_dir(days_dir, d) / DAY_META).read_text()) for d in days}
    plan = audit_plan(days, metas)
    checked, unavailable, compared, by_endpoint = 0, 0, 0, {}

    def ask(lo: int, hi: int):
        for url in endpoints:
            try:
                return url, get_logs(url, lo, hi - 1)
            except Exception as e:                          # next endpoint; counted if none answers
                log(f"audit: {url} [{lo}, {hi}): {type(e).__name__}: {str(e)[:120]}")
        return None, None

    for day, lo, hi in plan:
        url, got = ask(lo, hi)
        if got is None:
            unavailable += 1
            continue
        theirs, ours = rpc_rows(got), disk_rows(days_dir, day, lo, hi)
        if theirs != ours:
            raise RuntimeError(f"audit: {day} blocks [{lo:,}, {hi:,}) differ: {len(ours)} logs on "
                               f"disk, {len(theirs)} from {url}, "
                               f"{len(ours ^ theirs)} rows in only one of them")
        checked += 1
        compared += len(ours)
        by_endpoint[url] = by_endpoint.get(url, 0) + 1
    pre = {"blocks": [0, pre_logs_end], "ranges": 0, "logs": 0}
    if pre_logs_end:
        for lo in range(0, pre_logs_end, AUDIT_PRE_LOGS_SPAN):
            hi = min(lo + AUDIT_PRE_LOGS_SPAN, pre_logs_end)
            url, got = ask(lo, hi)
            if got is None:
                raise RuntimeError(f"audit: no endpoint answered blocks [{lo:,}, {hi:,}) before "
                                   f"the first logs partition")
            pre["ranges"] += 1
            pre["logs"] += len(got)
            if got:
                raise RuntimeError(f"audit: {len(got)} Approval logs in blocks [{lo:,}, {hi:,}), "
                                   f"before the first logs partition")
    if checked < AUDIT_MIN_RANGES:
        raise RuntimeError(f"audit: only {checked} ranges checked ({unavailable} unavailable), "
                           f"fewer than {AUDIT_MIN_RANGES}")
    rec = {"seed": AUDIT_SEED, "days": AUDIT_DAYS, "ranges_per_day": AUDIT_RANGES_PER_DAY,
           "blocks_per_range": AUDIT_BLOCKS, "ranges_planned": len(plan),
           "ranges_checked": checked, "ranges_unavailable": unavailable,
           "logs_compared": compared, "differences": 0, "by_endpoint": by_endpoint,
           "before_first_logs_partition": pre, "script_sha256": script_hash(),
           "audited_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (Path(days_dir) / AUDIT_FILE).write_text(json.dumps(rec, indent=1) + "\n")
    return rec


def http_get_logs(url: str, lo: int, hi: int, timeout: float = 60.0) -> list[dict]:
    """`eth_getLogs` for the Approval topic over blocks lo..hi (both included)."""
    import urllib.request
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getLogs",
                       "params": [{"fromBlock": hex(lo), "toBlock": hex(hi),
                                   "topics": [APPROVAL_TOPIC0]}]}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json",
                                                          "User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(f"{url}: {out['error']}")
    return out["result"]


# ================================================================================================
# Step 3: chunks
# ================================================================================================
def check_tiling(metas: list[dict]) -> None:
    """Raise unless the days, sorted by first block, continue each other from block 1."""
    metas = sorted(metas, key=lambda m: m["first_block"])
    if not metas:
        raise ValueError("no days")
    if metas[0]["first_block"] != 1 or metas[0]["first_parent_hash"] != GENESIS_HASH:
        raise ValueError("the first day does not begin with block 1 after the genesis block")
    for a, b in zip(metas, metas[1:]):
        if b["first_block"] != a["last_block"] + 1:
            raise ValueError(f"days {a['day']} and {b['day']} do not continue each other "
                             f"(blocks {a['last_block']} and {b['first_block']})")
        if b["first_parent_hash"] != a["last_hash"]:
            raise ValueError(f"day {b['day']} does not link to the last block of {a['day']}")


def write_chunk(stage: Path, rows: list[tuple]) -> dict:
    """Write `rows` (day rows of one chunk, sorted and unique) in the layout of
    `fetch_approvals_rpc.write_chunk`; returns the counts."""
    import pyarrow as pa
    import pyarrow.parquet as pq
    from fetch_approvals_rpc import _schemas
    log_schema, block_schema = _schemas()
    stage.mkdir(parents=True, exist_ok=True)
    if not rows:
        return {"rows": 0, "blocks_with_logs": 0}
    cols = list(zip(*rows))
    table = pa.table({"log_index": pa.array(cols[1], pa.uint64()),
                      "transaction_hash": pa.array(cols[2], pa.string()),
                      "block_number": pa.array(cols[0], pa.uint64()),
                      "address": pa.array(cols[3], pa.string()),
                      "data": pa.array(cols[4], pa.string()),
                      "topic0": pa.array(cols[5], pa.string()),
                      "topic1": pa.array(cols[6], pa.string()),
                      "topic2": pa.array(cols[7], pa.string())}, schema=log_schema)
    pq.write_table(table, stage / "logs.parquet", compression="snappy")
    stamps: dict[int, int] = {}
    for r in rows:
        if stamps.setdefault(r[0], r[8]) != r[8]:
            raise ValueError(f"two timestamps for block {r[0]}")
    numbers = sorted(stamps)
    pq.write_table(pa.table({"number": pa.array(numbers, pa.uint64()),
                             "timestamp": pa.array([hex(stamps[n]) for n in numbers], pa.string())},
                            schema=block_schema), stage / "blocks.parquet", compression="snappy")
    written = pq.read_metadata(stage / "logs.parquet").num_rows
    if written != len(rows):
        raise ValueError(f"{len(rows)} rows to write, {written} written")
    return {"rows": written, "blocks_with_logs": len(numbers)}


def chunk_rows(days_dir: Path, metas: list[dict], c0: int, c1: int) -> tuple[list[tuple], list]:
    """Rows of the days that overlap [c0, c1), restricted to it; and the days used with digests.
    Raises ValueError if a day file's digest differs from its record."""
    import pyarrow.parquet as pq
    rows, used = [], []
    for m in metas:
        if m["last_block"] < c0 or m["first_block"] >= c1:
            continue
        path = day_dir(days_dir, m["day"]) / DAY_FILE
        if sha256_file(path) != m["approvals_sha256"]:
            raise ValueError(f"day {m['day']}: file differs from its record")
        t = pq.read_table(path)
        names = t.column_names
        for r in zip(*(t[c].to_pylist() for c in names)):
            if c0 <= r[0] < c1:
                rows.append(tuple(r))
        used.append({"day": m["day"], "approvals_sha256": m["approvals_sha256"],
                     "first_block": m["first_block"], "last_block": m["last_block"]})
    return sort_unique(rows, f"chunk [{c0}, {c1})"), used


def run_chunks(days_dir: Path, out_dir: Path, chain: str, days: list[str], end_block: int,
               chunk_blocks: int = CHUNK_BLOCKS, log=print) -> int:
    """Place every chunk of the grid that is not on disk; write `_CHAIN_DONE` when all are.
    Returns the number of chunks placed. Refuses without a passed audit or a complete tiling."""
    audit_path = Path(days_dir) / AUDIT_FILE
    if not audit_path.exists():
        raise RuntimeError("no audit record: run the audit step first")
    audit = json.loads(audit_path.read_text())
    if audit.get("differences") != 0 or audit.get("ranges_checked", 0) < AUDIT_MIN_RANGES:
        raise RuntimeError("the audit record does not show a passed audit")
    missing = [d for d in days if not day_complete(days_dir, d)]
    if missing:
        raise RuntimeError(f"{len(missing)} days not on disk, first {missing[0]}")
    metas = [json.loads((day_dir(days_dir, d) / DAY_META).read_text()) for d in days]
    check_tiling(metas)
    if max(m["last_block"] for m in metas) != end_block:
        raise ValueError(f"the days end at block {max(m['last_block'] for m in metas)}, "
                         f"not at {end_block}")
    by_endpoint = audit.get("by_endpoint", {})
    # One string, as self_authorization.chunk_source reads it (asked last by its spot check).
    audit_main = max(sorted(by_endpoint), key=lambda u: by_endpoint[u]) if by_endpoint else None
    chain_out = Path(out_dir) / chain
    chain_out.mkdir(parents=True, exist_ok=True)
    placed = 0
    for c0, c1 in chunk_grid(end_block, chunk_blocks):
        target = chain_out / chunk_name(c0, c1)
        if (target / "_DONE").exists():
            continue
        if target.exists():
            raise RuntimeError(f"{target} exists without _DONE; remove it by hand after a look")
        t0 = time.time()
        rows, used = chunk_rows(Path(days_dir), metas, c0, c1)
        stage = chain_out / (chunk_name(c0, c1) + ".partial")
        if stage.exists():
            shutil.rmtree(stage)
        counts = write_chunk(stage, rows)
        (stage / "_SOURCE.json").write_text(json.dumps({
            "source": "aws-public-blockchain", "endpoint": DATASET,
            "audit_endpoint": audit_main, "chunk": [c0, c1], **counts,
            "days": used, "audit": {k: audit[k] for k in ("ranges_checked", "ranges_unavailable",
                                                         "logs_compared", "differences")},
            "seconds": round(time.time() - t0, 1), "script_sha256": script_hash(),
            "pulled_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, indent=1) + "\n")
        (stage / "_DONE").write_text("ok\n")
        os.replace(stage, target)
        placed += 1
        log(f"{chunk_name(c0, c1)}: {counts['rows']:,} rows from {len(used)} days")
    grid = chunk_grid(end_block, chunk_blocks)
    if all((chain_out / chunk_name(c0, c1) / "_DONE").exists() for c0, c1 in grid):
        (chain_out / "_CHAIN_DONE").write_text(f"0 {end_block + 1}\n")
    return placed


# ================================================================================================
# Command line
# ================================================================================================
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("step", choices=["days", "audit", "chunks"])
    ap.add_argument("--chain", default="eth")
    ap.add_argument("--days-dir", type=Path, default=DEFAULT_DAYS_DIR)
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    ap.add_argument("--from-day", default=FIRST_DAY)
    ap.add_argument("--to-day", default=END_DAY)
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    ap.add_argument("--endpoint", action="append", default=[],
                    help="public endpoint for the audit (repeat; asked in order)")
    a = ap.parse_args(argv)
    days = days_between(a.from_day, a.to_day)
    a.days_dir.mkdir(parents=True, exist_ok=True)
    if a.step == "days":
        return 1 if run_days(days, a.days_dir, a.workers) else 0
    window = days_between(FIRST_DAY, END_DAY)
    if a.step == "audit":
        if not a.endpoint:
            ap.error("the audit needs at least one --endpoint")
        missing = [d for d in window if not day_complete(a.days_dir, d)]
        if missing:
            raise SystemExit(f"{len(missing)} days not on disk, first {missing[0]}")
        metas = {d: json.loads((day_dir(a.days_dir, d) / DAY_META).read_text()) for d in window}
        first_logs = min(m["first_block"] for m in metas.values() if m["logs_partition"])
        rec = run_audit(a.days_dir, window, http_get_logs, a.endpoint, first_logs)
        print(json.dumps({k: rec[k] for k in ("ranges_checked", "ranges_unavailable",
                                              "logs_compared", "differences")}))
        return 0
    placed = run_chunks(a.days_dir, a.out_dir, a.chain, window, END_BLOCK)
    print(f"{placed} chunks placed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
