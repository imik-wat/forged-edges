#!/usr/bin/env python3
"""Who caused the approvals behind the candidate pairs of the self-authorization heuristic?

Question
--------
`self_authorization.py` bounds the effect of forgeable approvals from two sides and, when only the
upper bound moves, reads "not attributed": the logs carry no transaction sender, so a zero-value
approval that the owner wrote (a revocation) looks the same as one that a stranger caused. This
script joins each approval in question to its transaction and removes that ambiguity. It answers
two things: how many candidate pairs exist only through approvals that the named owner did not
cause, and whether the heuristic's output changes when those pairs are removed.

Evidence, per Approval record
-----------------------------
That the named owner caused it (any one record of this kind makes a pair "owner-caused"):
  registry_positive       a registry token recorded a positive allowance (class A). The token's
                          code emits that only after the owner's `approve`, a permit the owner
                          signed, or the use of an allowance the owner gave. No lookup is needed.
  owner_sent              the transaction that carries the record was sent by the owner.
  allowance_spent         registry token, zero value, not sent by the owner, and the log next to
                          the record moves a positive amount of that token out of the owner: an
                          allowance that the owner gave was used up.
That the owner did not cause it:
  stranger_zero_transfer  registry token, zero value, not sent by the owner, the transaction moves
                          a zero amount of that token out of the owner and no positive amount: the
                          by-product of a zero-value `transferFrom`, which needs no allowance.
No evidence either way:
  emitter_controlled      token outside the registry, not sent by the owner: the contract decides
                          what it emits, whatever the value.
  unexplained             registry token, zero value, not sent by the owner, and neither of the
                          two patterns above (for example a relayed permit of zero).
  no_receipt              the transaction could not be fetched or its receipt does not contain
                          the record.

Pairs (the first rule that applies)
-----------------------------------
  owner_caused   at least one record with evidence that the owner caused it
  incomplete     otherwise, at least one record without a receipt
  forged         otherwise, every record is a stranger_zero_transfer
  unresolved     otherwise

Arms, on the candidate pairs of `self_authorization.py` (same code: `candidates`)
---------------------------------------------------------------------------------
  raw            every candidate pair
  no_forged      raw without the forged pairs: removes only what is shown not to be the owner's
  owner_caused   the owner-caused pairs only: removes everything not shown to be the owner's

Readings, fixed on 2026-11-17 before the run of record
------------------------------------------------------
Each arm is compared with raw by the rule of `self_authorization.py` (moves: at least 0.01 of kept
pairs, of clustered addresses or of entities differ; barely: all three below 0.001; small:
otherwise). `raw_vs_no_forged` is the lower bound and `raw_vs_owner_caused` the upper bound, and
the verdict is that script's: "moves" only if the lower bound moves; "not attributed" if only the
upper bound does; otherwise the upper bound's reading.
These readings were fixed after two pilots of `self_authorization.py` and one exploratory
attribution (`exploratory/attribute_zero_approvals.py`), all on windows that lie inside the window
of record. They are therefore not independent of the data, and the artefact says so.

Also reported, without a reading: records and pairs by kind; for the forged pairs, how many pass
the two limits of ten and how many are removed by which limit, the accounts behind them and how
concentrated they are; the owner-caused pairs that the forged pairs push over a limit; the raw
entities that hold several no_forged entities; for the unresolved pairs that reach the raw output,
what their records are (kind, class of token, value, sender). Those pairs are what separates the
two bounds.

Inputs: the Approval window on disk and the account kinds in the cache (run
`self_authorization.py` on the same window first; account lookups here are offline and a missing
kind raises); transaction receipts from public endpoints, cached in
`data/receipts/<chain>.jsonl`.
Outputs: `results/approval_attribution_<chain>[_arbiscan]_w<from>-<to>[_PILOT].json`, with
`_VALIDATION_FAILED` appended when a check fails.
Checks: a receipt is accepted only if it carries the transaction hash asked for; a record counts
as looked up only if its receipt contains an Approval log with the record's log index, token,
owner, spender and value; a sample of the cached receipts is asked again from another endpoint
and any difference raises; the candidate counts must equal those of the `self_authorization`
artefact of the same window when one is on disk (required for the run of record); a record
without a receipt fails validation.
Failure modes (all loud): account kind missing from the cache (KeyError from `account_status`);
receipt audit contradiction (RuntimeError); no completed chunk (FileNotFoundError).
Complexity: two passes over the window's logs, O(rows); one receipt per transaction of the pairs
without a registry_positive record (24,214 transactions on the 49-chunk pilot window).
Limitations: account kinds are the node's state at lookup time; an approval that predates the
window is not seen, so a pair whose only record inside the window is a stranger's can be
owner-caused over the full history; `emitter_controlled` is not evidence of forgery.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import self_authorization as sa  # noqa: E402

ep, dr = sa.ep, sa.dr
REPO = sa.REPO
TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
APPROVAL_TOPIC0 = sa.APPROVAL_TOPIC0
REGISTRY_POSITIVE, OWNER_SENT, ALLOWANCE_SPENT = "registry_positive", "owner_sent", "allowance_spent"
STRANGER, EMITTER, UNEXPLAINED, NO_RECEIPT = ("stranger_zero_transfer", "emitter_controlled",
                                              "unexplained", "no_receipt")
ROW_CLASSES = (REGISTRY_POSITIVE, OWNER_SENT, ALLOWANCE_SPENT, STRANGER, EMITTER, UNEXPLAINED,
               NO_RECEIPT)
OWNER_EVIDENCE = frozenset({REGISTRY_POSITIVE, OWNER_SENT, ALLOWANCE_SPENT})
OWNER_CAUSED, INCOMPLETE, FORGED, UNRESOLVED = "owner_caused", "incomplete", "forged", "unresolved"
PAIR_CLASSES = (OWNER_CAUSED, INCOMPLETE, FORGED, UNRESOLVED)
PAIR_CODE = {c: i for i, c in enumerate(PAIR_CLASSES)}
COMPARISONS = {"raw_vs_no_forged": ("raw", "no_forged"), "raw_vs_owner_caused": ("raw", "owner_caused")}
LOWER_BOUND, UPPER_BOUND = "raw_vs_no_forged", "raw_vs_owner_caused"
RECEIPT_BATCH, RECEIPT_PASSES, RECEIPT_RETRIES = 40, 4, 2
AUDIT_SAMPLE, AUDIT_SEED = 200, 20261117
# Measured 2026-11-17 with batches of 40 receipts: these two answer all 40; publicnode answers
# none, drpc only single calls. arb1.arbitrum.io is left to `fetch_approvals_rpc.py`.
RECEIPT_ENDPOINTS = {"arbitrum-one": ["https://arbitrum-one.public.blastapi.io",
                                      "https://api.zan.top/arb-one"],
                     "optimism": ["https://optimism.gateway.tenderly.co",
                                  "https://mainnet.optimism.io",
                                  "https://optimism.drpc.org"],
                     "base": ["https://base-mainnet.public.blastapi.io",
                              "https://base.gateway.tenderly.co",
                              "https://mainnet.base.org"],
                     "eth": ["https://rpc.mevblocker.io",
                             "https://ethereum-rpc.publicnode.com",
                             "https://api.zan.top/eth-mainnet"]}
# Receipts per request for the endpoints that answer fewer than RECEIPT_BATCH. Measured on
# 2026-11-18 on Optimism with transactions of blocks 132 to 133 million: these three return the
# same receipts, in batches of at most 10, 10 and 3 (the first about 20 receipts per second).
# api.zan.top and op-pokt.nodies.app returned none of 60 such receipts, though both serve the
# receipts of the newest blocks; publicnode refuses them as archive requests. mainnet.optimism.io
# is also the source of the pull, so receipts are fetched after the pull has ended.
# Base (measured 2026-12-01 with 40 transactions of blocks 10.0 to 10.5 million and 40 of the
# newest chunk): blastapi, tenderly and mainnet.base.org return the same 80 receipts (status, logs,
# block, sender), blastapi in batches of 40, the other two in batches of at most 10 (tenderly
# served 60 of 80 in batches of 20, mainnet.base.org hit its limit of 25 requests a second).
# publicnode and meowrpc refuse older receipts as archive requests, api.zan.top and llamarpc
# served none, drpc served part even one at a time.
# Ethereum (E18, measured 2026-12-10 with 40 transactions of 1 June 2017 and 40 of 30 November
# 2026, batches of 40): mevblocker, publicnode and api.zan.top return the same 80 receipts (status,
# logs, block, sender). blastapi served 13 under its compute-unit limit, and for transactions before
# the Byzantium fork it gives a status of 0x1 where the others give none (logs, block and sender
# agree; the reduced receipt has no status); tenderly, flashbots, nodies, drpc and merkle served no
# batch. Ethereum receipts are built from the AWS dataset (`fetch_lookups_aws.py`), so these
# endpoints serve the audit and any receipt the cache lacks.
RECEIPT_BATCH_LIMIT = {"https://optimism.gateway.tenderly.co": 10,
                       "https://mainnet.optimism.io": 10,
                       "https://optimism.drpc.org": 3,
                       "https://base.gateway.tenderly.co": 10,
                       "https://mainnet.base.org": 10}
TOKEN_CLASSES = ("registry", "exact_impersonator", "decorated_impersonator", "other")
ROW_COLUMNS = ["address", "data", "topic1", "topic2", "transaction_hash", "block_number",
               "log_index"]
READINGS = {
    "lower_bound": LOWER_BOUND, "upper_bound": UPPER_BOUND,
    "rule": "as self_authorization.py: moves, barely or small on the shares of kept pairs, "
            "clustered addresses and entities that differ",
    "verdict": "moves only if the lower bound reads moves; 'not attributed' if only the upper "
               "bound does; otherwise the upper bound's reading",
    "fixed": "2026-11-17, before the run of record",
    "not_independent_of_the_data": "fixed after two pilots of self_authorization.py and one "
                                   "exploratory attribution on windows inside the window of record",
}


# ================================================================================================
# Evidence
# ================================================================================================
def row_class(owner: str, registry: bool, zero: bool, log_index: int, token: str,
              receipt: dict | None) -> str:
    """Kind of evidence one Approval record gives (see the module docstring).

    owner, token: lower-case 0x strings; registry: the token is a registry token; zero: the
    record's value is zero; receipt: the reduced receipt of its transaction (`reduce_receipt`) or
    None. A registry record of positive value needs no receipt.
    """
    if registry and not zero:
        return REGISTRY_POSITIVE
    if receipt is None:
        return NO_RECEIPT
    if receipt["from"] == owner:
        return OWNER_SENT
    if not registry:
        return EMITTER
    out = [(i, positive) for i, tok, sender, positive in receipt["transfers"]
           if tok == token and sender == owner]
    if any(positive and abs(i - log_index) == 1 for i, positive in out):
        return ALLOWANCE_SPENT
    if any(positive for _, positive in out):
        return UNEXPLAINED                      # the owner's tokens moved, but not beside the record
    return STRANGER if out else UNEXPLAINED


def pair_class(classes) -> str:
    """Class of a pair from the kinds of its records (a non-empty collection)."""
    classes = set(classes)
    if not classes:
        raise ValueError("a pair without a record has no class")
    if classes & OWNER_EVIDENCE:
        return OWNER_CAUSED
    if NO_RECEIPT in classes:
        return INCOMPLETE
    return FORGED if classes == {STRANGER} else UNRESOLVED


# ================================================================================================
# Receipts
# ================================================================================================
def _is_zero(data: str) -> bool:
    return data in ("0x", "") or int(data, 16) == 0


def reduce_receipt(rec: dict) -> dict:
    """What the attribution needs from a receipt: the sender, the Transfer logs (log index, token,
    sender, positive value or not) and the Approval logs (log index, token, owner, spender,
    value zero or not). Addresses lower case. Logs of another shape are left out."""
    transfers, approvals = [], []
    for g in rec["logs"]:
        topics = [t.lower() for t in g["topics"]]
        if len(topics) != 3 or len(g["data"]) != 66:
            continue
        item = [int(g["logIndex"], 16), g["address"].lower(), "0x" + topics[1][-40:]]
        if topics[0] == TRANSFER_TOPIC0:
            transfers.append(item + [not _is_zero(g["data"])])
        elif topics[0] == APPROVAL_TOPIC0:
            approvals.append(item + ["0x" + topics[2][-40:], _is_zero(g["data"])])
    return {"from": rec["from"].lower(), "transfers": transfers, "approvals": approvals}


def receipt_has(receipt: dict, log_index: int, token: str, owner: str, spender: str,
                zero: bool) -> bool:
    """Does the reduced receipt contain exactly this Approval record?"""
    return [log_index, token, owner, spender, zero] in receipt["approvals"]


def ask_receipts(hashes: list[str], url: str, call) -> dict[str, dict]:
    """One batch against one endpoint: {hash: reduced receipt} for the receipts that came back
    with the hash asked for. `call(calls, url) -> list` as `token_meta._rpc_batch`."""
    calls = [{"jsonrpc": "2.0", "id": j, "method": "eth_getTransactionReceipt", "params": [h]}
             for j, h in enumerate(hashes)]
    out = {}
    for r in call(calls, url) or []:
        if not (isinstance(r, dict) and isinstance(r.get("result"), dict)):
            continue
        j, rec = r.get("id"), r["result"]
        if not isinstance(j, int) or not 0 <= j < len(hashes):
            continue
        if str(rec.get("transactionHash", "")).lower() != hashes[j].lower():
            continue
        try:
            out[hashes[j]] = reduce_receipt(rec)
        except (KeyError, ValueError, TypeError):
            continue                               # malformed: stays unanswered, asked elsewhere
    return out


def receipt_call(calls: list[dict], url: str) -> list:
    """`token_meta._rpc_batch` with few retries: an endpoint that does not answer is asked again
    in the next pass, after the others."""
    from src.token_meta import _rpc_batch
    return _rpc_batch(calls, url, retries=RECEIPT_RETRIES)


def load_cache(path: Path) -> dict[str, dict]:
    """The receipt cache: one JSON object per line, {"tx", "endpoint", "receipt"}."""
    out = {}
    if path.exists():
        with path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    out[item["tx"]] = item
    return out


def receipt_batch(url: str, batch: int = RECEIPT_BATCH, limits: dict | None = None) -> int:
    """Receipts per request for one endpoint: `batch`, or the endpoint's own limit when that is
    lower (`limits`, RECEIPT_BATCH_LIMIT when None). Raises ValueError on a size below 1."""
    limits = RECEIPT_BATCH_LIMIT if limits is None else limits
    size = min(batch, limits.get(url, batch))
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise ValueError(f"receipts per request must be a positive integer, got {size!r} for {url}")
    return size


def fetch_receipts(hashes: list[str], endpoints: list[str], call, cache_path: Path | None = None,
                   offline: bool = False, batch: int = RECEIPT_BATCH, passes: int = RECEIPT_PASSES,
                   log=print, limits: dict | None = None) -> tuple[dict[str, dict], dict]:
    """Reduced receipts for the transactions, from the cache and then from the endpoints.

    Every endpoint is tried for what is still missing, `passes` times over, with requests of
    `receipt_batch(url, batch, limits)` receipts. A receipt is cached with the endpoint that
    served it. Returns ({hash: {"endpoint", "receipt"}}, counts); a transaction that no endpoint
    answered is absent from the first.
    """
    cache = load_cache(cache_path) if cache_path else {}
    have = {h: cache[h] for h in hashes if h in cache}
    stats = {"transactions": len(hashes), "from_cache": len(have), "fetched": 0,
             "by_endpoint": Counter()}
    if not offline:
        sink = None
        if cache_path:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            sink = cache_path.open("a", encoding="utf-8")
        try:
            for _ in range(passes):
                for url in endpoints:
                    todo = [h for h in hashes if h not in have]
                    step = receipt_batch(url, batch, limits)
                    for i in range(0, len(todo), step):
                        part = todo[i:i + step]
                        for h, rec in ask_receipts(part, url, call).items():
                            have[h] = {"tx": h, "endpoint": url, "receipt": rec}
                            stats["fetched"] += 1
                            stats["by_endpoint"][url] += 1
                            if sink:
                                sink.write(json.dumps(have[h], separators=(",", ":")) + "\n")
                    if todo:
                        log(f"receipts: {len(have):,} of {len(hashes):,} after {url}")
        finally:
            if sink:
                sink.close()
    stats["missing"] = len(hashes) - len(have)
    stats["by_endpoint"] = dict(stats["by_endpoint"])
    return have, stats


def audit_receipts(have: dict[str, dict], endpoints: list[str], call, sample: int = AUDIT_SAMPLE,
                   seed: int = AUDIT_SEED, batch: int = RECEIPT_BATCH,
                   limits: dict | None = None) -> dict:
    """Ask a fixed sample of the receipts again from an endpoint other than the one that served
    each and compare. Raises RuntimeError on a difference; a receipt that the other endpoints do
    not return is counted as not checked."""
    keys = sorted(have)
    picked = random.Random(seed).sample(keys, min(sample, len(keys)))
    checked = unanswered = 0
    for url in endpoints:
        todo = [h for h in picked if have[h]["endpoint"] != url and "audited" not in have[h]]
        step = receipt_batch(url, batch, limits)
        for i in range(0, len(todo), step):
            for h, rec in ask_receipts(todo[i:i + step], url, call).items():
                if rec != have[h]["receipt"]:
                    raise RuntimeError(f"receipt audit: {h} differs between {have[h]['endpoint']} "
                                       f"and {url}; nothing is written")
                have[h]["audited"] = url
                checked += 1
    unanswered = sum(1 for h in picked if "audited" not in have[h])
    for h in picked:
        have[h].pop("audited", None)
    return {"sampled": len(picked), "checked": checked, "not_checked": unanswered,
            "contradicted": 0}


# ================================================================================================
# Records of the pairs that need a lookup
# ================================================================================================
def collect_rows(jobs: list, need: np.ndarray) -> list[dict]:
    """Every ERC-20-form Approval record of the pairs in `need` ((k, 40) uint8 owner + spender),
    with the index of its pair in `need`, its token, whether its value is zero and whether the
    token is a registry token. Needs `sa._init` (token sets) in this process."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    registry, exact, decorated = sa._G["sets"]
    index = {need[i].tobytes(): i for i in range(len(need))}
    rows = []
    if not len(need):
        return rows
    for lp, _, _ in jobs:
        whole = pq.read_table(lp, columns=ROW_COLUMNS)
        whole = whole.filter(pc.and_(pc.equal(pc.utf8_length(whole["data"]), sa.ERC20_DATA_HEXLEN),
                                     pc.and_(pc.is_valid(whole["topic1"]),
                                             pc.is_valid(whole["topic2"])))).combine_chunks()
        # slices of sa.SCAN_SLICE_ROWS rows: a larger string column cannot be combined (see there);
        # rows keep their order, so the output is the same as from one pass
        for start in range(0, whole.num_rows, sa.SCAN_SLICE_ROWS):
            rows += _rows_of(whole.slice(start, sa.SCAN_SLICE_ROWS), need, index, registry, exact,
                             decorated)
    return rows


def _rows_of(t, need: np.ndarray, index: dict, registry, exact, decorated) -> list[dict]:
    """The records of `collect_rows` in one table of at most sa.SCAN_SLICE_ROWS rows."""
    import pyarrow as pa
    import pyarrow.compute as pc

    rows = []
    if not t.num_rows:
        return rows

    def col(name):
        c = t.column(name)
        return c.combine_chunks() if isinstance(c, pa.ChunkedArray) else c
    owner, _ = ep.topic_addresses(col("topic1"))
    spender, _ = ep.topic_addresses(col("topic2"))
    keys = np.concatenate([owner, spender], axis=1)
    hit = np.flatnonzero(dr.rows_in(keys, need))
    if not len(hit):
        return rows
    sub = t.take(pa.array(hit))
    token = pc.utf8_lower(sub["address"])
    is_reg = pc.is_in(token, value_set=registry).to_pylist()
    is_exact = pc.is_in(token, value_set=exact).to_pylist()
    is_decor = pc.is_in(token, value_set=decorated).to_pylist()
    zero = pc.equal(sub["data"], sa.ZERO_DATA).to_pylist()
    token, tx = token.to_pylist(), pc.utf8_lower(sub["transaction_hash"]).to_pylist()
    block, logi = sub["block_number"].to_pylist(), sub["log_index"].to_pylist()
    for n, i in enumerate(hit.tolist()):
        k = keys[i]
        rows.append({"pair": index[k.tobytes()], "owner": "0x" + k[:20].tobytes().hex(),
                     "spender": "0x" + k[20:].tobytes().hex(), "token": token[n],
                     "registry": bool(is_reg[n]), "zero": bool(zero[n]), "tx": tx[n],
                     "token_class": TOKEN_CLASSES[0 if is_reg[n] else 1 if is_exact[n]
                                                  else 2 if is_decor[n] else 3],
                     "block": int(block[n]), "log_index": int(logi[n])})
    return rows


def classify_rows(rows: list[dict], receipts: dict[str, dict]) -> dict:
    """Set `class` on every row and count the receipts that do not contain their record. A record
    of positive value on a registry token needs no receipt."""
    mismatched = 0
    for r in rows:
        rec = None
        if not (r["registry"] and not r["zero"]):
            item = receipts.get(r["tx"])
            rec = item["receipt"] if item else None
            if rec is not None and not receipt_has(rec, r["log_index"], r["token"], r["owner"],
                                                   r["spender"], r["zero"]):
                mismatched += 1
                rec = None
        r["class"] = row_class(r["owner"], r["registry"], r["zero"], r["log_index"], r["token"], rec)
        r["sender"] = rec["from"] if rec else None
    return {"rows": len(rows), "receipt_does_not_contain_the_record": mismatched,
            "by_class": {c: sum(1 for r in rows if r["class"] == c) for c in ROW_CLASSES}}


# ================================================================================================
# Run
# ================================================================================================
def _top(counter: Counter, n: int = 3) -> list:
    return [[k, int(v)] for k, v in counter.most_common(n)]


def records_to_attribute(chain: str, chain_dir: Path, results_dir: Path, status_fn,
                         labels: str = "dune", workers: int = ep.DEFAULT_WORKERS,
                         limit_chunks: int | None = None,
                         min_coverage: float = sa.DEFAULT_MIN_COVERAGE,
                         labels_dir: Path = dr.LABELS_DIR) -> dict:
    """The first steps of `run`: the scan, the candidate pairs, the indices of those without a
    registry_positive record (`need_idx`), their records (`rows`) and the transactions whose
    receipts the attribution needs (`lookups`, sorted). Shared with `--plan-out`, so a plan lists
    exactly what `run` will ask for. Nothing is written."""
    exch, label_prov = dr.load_exchange_addresses(chain, labels, labels_dir)
    win, jobs, scan = sa.scan_window(chain, chain_dir, results_dir, workers, limit_chunks)
    cand = sa.candidates(chain, scan["keys"], scan["masks"], status_fn, exch, min_coverage)
    need_idx = np.flatnonzero((cand["masks"] & ep.A) == 0)
    sa._init(*ep.load_token_sets(chain, results_dir))
    rows = collect_rows(jobs, cand["keys"][need_idx])
    lookups = sorted({r["tx"] for r in rows if not (r["registry"] and not r["zero"])})
    return {"exch": exch, "label_prov": label_prov, "win": win, "jobs": jobs, "scan": scan,
            "cand": cand, "need_idx": need_idx, "rows": rows, "lookups": lookups}


def plan(chain: str, chain_dir: Path, results_dir: Path, status_fn, labels: str = "dune",
         workers: int = ep.DEFAULT_WORKERS, labels_dir: Path = dr.LABELS_DIR) -> dict:
    """What a run will need from outside the Approval window, without asking for it: the
    transactions whose receipts it reads (with their blocks), and the owners and spenders of the
    candidate pairs without a registry_positive record (a superset of the accounts of the forged
    pairs, whose registry transfers `forged_senders.py` reads)."""
    rec = records_to_attribute(chain, chain_dir, results_dir, status_fn, labels, workers,
                               labels_dir=labels_dir)
    block_of = {}
    for r in rec["rows"]:
        if block_of.setdefault(r["tx"], r["block"]) != r["block"]:
            raise ValueError(f"transaction {r['tx']} in two blocks")
    return {"chain": chain, "window": rec["win"]["window"],
            "candidate_pairs": int(len(rec["cand"]["keys"])),
            "pairs_without_registry_positive": int(len(rec["need_idx"])),
            "records": len(rec["rows"]),
            "lookups": [[h, block_of[h]] for h in rec["lookups"]],
            "owners": sorted({r["owner"] for r in rec["rows"]}),
            "spenders": sorted({r["spender"] for r in rec["rows"]})}


def run(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts_fn,
        labels: str = "dune", workers: int = ep.DEFAULT_WORKERS, limit_chunks: int | None = None,
        min_coverage: float = sa.DEFAULT_MIN_COVERAGE, labels_dir: Path = dr.LABELS_DIR,
        log=print) -> dict:
    """Candidates as `self_authorization.run`, records and receipts of the pairs without a
    registry_positive record, pair classes, the three arms and their comparisons.

    `status_fn(addresses) -> ({address: kind}, stats)`; `receipts_fn(hashes) -> ({hash: {"endpoint",
    "receipt"}}, stats including "audit")`. Nothing is written by this function.
    """
    t0 = time.time()
    rec = records_to_attribute(chain, chain_dir, results_dir, status_fn, labels, workers,
                               limit_chunks, min_coverage, labels_dir)
    exch, label_prov, win, jobs, scan, cand = (rec["exch"], rec["label_prov"], rec["win"],
                                               rec["jobs"], rec["scan"], rec["cand"])
    keys, masks, o_ids, s_ids, n_nodes = (cand["keys"], cand["masks"], cand["o_ids"],
                                          cand["s_ids"], cand["n_nodes"])
    m = len(keys)
    has_a = (masks & ep.A) != 0
    need_idx, rows, lookups = rec["need_idx"], rec["rows"], rec["lookups"]
    log(f"{chain}: {m:,} candidate pairs, {len(need_idx):,} without a positive registry record, "
        f"{time.time() - t0:.0f}s")
    receipts, receipt_stats = receipts_fn(lookups)
    row_stats = classify_rows(rows, receipts)

    by_pair: dict[int, set] = {}
    for r in rows:
        by_pair.setdefault(r["pair"], set()).add(r["class"])
    codes = np.full(m, PAIR_CODE[OWNER_CAUSED], dtype=np.uint8)
    without_rows = 0
    for j, i in enumerate(need_idx.tolist()):
        if j not in by_pair:
            without_rows += 1
            codes[i] = PAIR_CODE[UNRESOLVED]
        else:
            codes[i] = PAIR_CODE[pair_class(by_pair[j])]
    forged = codes == PAIR_CODE[FORGED]
    owner_caused = codes == PAIR_CODE[OWNER_CAUSED]

    arms = {"raw": sa.heuristic(o_ids, s_ids, n_nodes),
            "no_forged": sa.heuristic(o_ids[~forged], s_ids[~forged], n_nodes),
            "owner_caused": sa.heuristic(o_ids[owner_caused], s_ids[owner_caused], n_nodes)}
    comparisons = {name: sa.compare(arms[x], arms[y], n_nodes) for name, (x, y) in COMPARISONS.items()}

    # --- the forged pairs: who made them, and what the two limits do with them -------------------
    outdeg, indeg = np.bincount(o_ids, minlength=n_nodes), np.bincount(s_ids, minlength=n_nodes)
    fo, fs = o_ids[forged], s_ids[forged]
    sp_over, ow_over = indeg[fs] > sa.DEGREE_CAP, outdeg[fo] > sa.DEGREE_CAP
    pair_of_need = {j: i for j, i in enumerate(need_idx.tolist())}
    stranger_rows = [r for r in rows if r["class"] == STRANGER and forged[pair_of_need[r["pair"]]]]
    senders = Counter(r["sender"] for r in stranger_rows)
    sender_pairs = Counter()
    for sender, pair in {(r["sender"], r["pair"]) for r in stranger_rows}:
        sender_pairs[sender] += 1
    per_spender = np.bincount(fs, minlength=n_nodes)
    blocks = [r["block"] for r in stranger_rows]
    forged_block = {
        "pairs": int(forged.sum()),
        "share_of_candidate_pairs": sa._share(int(forged.sum()), m),
        "share_of_pairs_without_a_positive_registry_record": sa._share(int(forged.sum()), len(need_idx)),
        "records": len(stranger_rows),
        "distinct_spenders": int(len(np.unique(fs))), "distinct_owners": int(len(np.unique(fo))),
        "distinct_transaction_senders": len(senders),
        "records_sent_by_the_named_spender": sum(1 for r in stranger_rows if r["sender"] == r["spender"]),
        "pairs_of_the_most_active_sender": int(max(sender_pairs.values())) if sender_pairs else 0,
        "most_owners_named_by_one_spender": int(per_spender.max()) if len(fs) else 0,
        "kept_in_raw": int((~sp_over & ~ow_over).sum()),
        "removed_because_the_spender_is_over_the_limit": int(sp_over.sum()),
        "removed_because_only_the_owner_is_over_the_limit": int((~sp_over & ow_over).sum()),
        "spender_within_the_limit": int((~sp_over).sum()),
        "tokens_by_records": _top(Counter(r["token"] for r in stranger_rows)),
        "block_span": [min(blocks), max(blocks)] if blocks else None,
    }

    # --- what the forged pairs do to pairs the owner caused, and to entities ---------------------
    pid = o_ids.astype(np.int64) * n_nodes + s_ids
    raw_kept = set((arms["raw"]["ko"] * np.int64(n_nodes) + arms["raw"]["ks"]).tolist())
    nf = arms["no_forged"]
    nf_kept = set((nf["ko"] * np.int64(n_nodes) + nf["ks"]).tolist())
    suppressed = nf_kept - raw_kept
    code_of = dict(zip(pid.tolist(), codes.tolist()))
    la, lb = arms["raw"]["labels"], nf["labels"]
    in_both = (la >= 0) & (lb >= 0)
    joined = 0
    if in_both.any():
        label_pairs = np.unique(np.stack([la[in_both], lb[in_both]], axis=1), axis=0)
        _, inside = np.unique(label_pairs[:, 0], return_counts=True)
        joined = int((inside >= 2).sum())
    effects = {
        "pairs_removed_from_the_output_by_forged_pairs": len(suppressed),
        "of_which_owner_caused": sum(1 for p in suppressed if code_of[p] == PAIR_CODE[OWNER_CAUSED]),
        "raw_entities_holding_several_no_forged_entities": joined,
        "forged_pairs_in_the_raw_output": len({int(p) for p in pid[forged].tolist()} & raw_kept),
    }

    # --- the pairs without evidence either way that reach the output -----------------------------
    unresolved = codes == PAIR_CODE[UNRESOLVED]
    kept_unresolved = {j for j, i in enumerate(need_idx.tolist())
                       if unresolved[i] and int(pid[i]) in raw_kept}
    their_rows = [r for r in rows if r["pair"] in kept_unresolved]
    kinds_of_pair: dict[int, set] = {}
    for r in their_rows:
        kinds_of_pair.setdefault(r["pair"], set()).add(r["class"])
    unresolved_block = {
        "pairs": int(unresolved.sum()),
        "in_the_raw_output": len(kept_unresolved),
        "of_those": {
            "records": len(their_rows),
            "records_by_kind": {c: sum(1 for r in their_rows if r["class"] == c) for c in ROW_CLASSES
                                if any(r["class"] == c for r in their_rows)},
            "records_by_token_class": {c: sum(1 for r in their_rows if r["token_class"] == c)
                                       for c in TOKEN_CLASSES},
            "records_of_positive_value": sum(1 for r in their_rows if not r["zero"]),
            "records_sent_by_the_named_spender": sum(1 for r in their_rows
                                                     if r["sender"] == r["spender"]),
            "distinct_tokens": len({r["token"] for r in their_rows}),
            "pairs_with_emitter_controlled_records_only": sum(
                1 for k in kinds_of_pair.values() if k == {EMITTER}),
        },
    }

    pair_counts = {c: int((codes == PAIR_CODE[c]).sum()) for c in PAIR_CLASSES}
    need_codes = codes[need_idx]
    return {
        "chain": chain,
        "question": "who caused the approvals behind the candidate pairs of the self-authorization "
                    "heuristic, and does its output change without the ones the owner did not cause",
        "readings": READINGS, "degree_limit": sa.DEGREE_CAP,
        "window": {"blocks": win["window"], "chunks_used": win["chunks_used"],
                   "chunks_completed_on_disk": win["chunks_completed_on_disk"],
                   "corpus_complete": win["corpus_complete"], "limited_to_chunks": limit_chunks},
        "labels": label_prov,
        "candidates": {"pairs": int(m), "addresses": n_nodes,
                       "with_a_positive_registry_record": int(has_a.sum()),
                       "without": int(len(need_idx)), "without_and_no_record_found": without_rows},
        "records": row_stats,
        "receipts": receipt_stats,
        "pairs": pair_counts,
        "pairs_without_a_positive_registry_record": {
            c: int((need_codes == PAIR_CODE[c]).sum()) for c in PAIR_CLASSES},
        "forged_pairs": forged_block,
        "unresolved_pairs": unresolved_block,
        "effects": effects,
        "arms": {name: a["summary"] for name, a in arms.items()},
        "comparisons": comparisons,
        "reading_lower_bound": comparisons[LOWER_BOUND]["reading"],
        "reading_upper_bound": comparisons[UPPER_BOUND]["reading"],
        "verdict": sa.verdict(comparisons[UPPER_BOUND]["reading"], comparisons[LOWER_BOUND]["reading"]),
        "seconds": round(time.time() - t0, 1),
    }


def validate(result: dict, sa_artefact: dict | None, of_record: bool) -> dict:
    """Internal consistency, completeness of the lookups, and agreement with the artefact of
    `self_authorization.py` for the same window (required for a run of record)."""
    c, p, rec, rows, arms = (result["candidates"], result["pairs"], result["receipts"],
                             result["records"], result["arms"])
    n = {a: arms[a]["pairs_between_active_eoas"] for a in arms}
    checks = {
        "pair_classes_add_up": sum(p.values()) == c["pairs"],
        "record_kinds_add_up": sum(rows["by_class"].values()) == rows["rows"],
        "every_pair_has_a_record": c["without_and_no_record_found"] == 0,
        "no_receipt_missing": rec["missing"] == 0 and rows["by_class"][NO_RECEIPT] == 0,
        "every_receipt_contains_its_record": rows["receipt_does_not_contain_the_record"] == 0,
        "receipt_audit_checked_something": rec["transactions"] == 0 or rec["audit"]["checked"] > 0
        or (rec["audit"].get("note") == "offline" and not of_record),
        "arms_nested": n["owner_caused"] <= n["no_forged"] <= n["raw"] == c["pairs"],
        "arm_sizes_match_the_classes": n["no_forged"] == c["pairs"] - p[FORGED]
        and n["owner_caused"] == p[OWNER_CAUSED],
        "pairs_kept_within_candidates": all(arms[a]["pairs_kept"] + arms[a]["pairs_dropped_by_limit"]
                                            == n[a] for a in arms),
        "forged_pairs_add_up": result["forged_pairs"]["kept_in_raw"]
        + result["forged_pairs"]["removed_because_the_spender_is_over_the_limit"]
        + result["forged_pairs"]["removed_because_only_the_owner_is_over_the_limit"] == p[FORGED]
        and result["forged_pairs"]["kept_in_raw"] == result["effects"]["forged_pairs_in_the_raw_output"],
    }
    if sa_artefact is None:
        checks["same_candidates_as_self_authorization"] = not of_record
        agreement = "no self_authorization artefact for this window on disk"
    else:
        same = (sa_artefact["window"]["blocks"] == result["window"]["blocks"]
                and sa_artefact["funnel"]["candidate_pairs"] == c["pairs"]
                and sa_artefact["funnel"]["candidate_addresses"] == c["addresses"]
                and sa_artefact["arms"]["raw"] == arms["raw"])
        checks["same_candidates_as_self_authorization"] = bool(same)
        agreement = "compared with the self_authorization artefact of the same window"
    return {"ok": all(checks.values()), "checks": checks, "self_authorization": agreement}


def artefact_name(chain: str, labels: str, window: list, pilot: bool, ok: bool,
                  stem: str = "approval_attribution") -> str:
    name = f"{stem}_{chain}"
    if labels != "dune":
        name += f"_{labels}"
    name += f"_w{window[0]}-{window[1]}"
    if pilot:
        name += "_PILOT"
    if not ok:
        name += "_VALIDATION_FAILED"
    return name + ".json"


def manifest(chain_dir: Path) -> dict:
    base = sa.manifest(chain_dir)
    for s in ("approval_attribution.py", "fetch_approvals_rpc.py", "fetch_approvals_aws.py",
              "fetch_lookups_aws.py"):
        base["scripts_sha256"][s] = hashlib.sha256((HERE / s).read_bytes()).hexdigest()
    return base


def chunk_sources(chunks: list) -> dict:
    """How many chunks of the window came from which source, as `self_authorization` counts
    them: HyperSync without a marker, otherwise the source its `_SOURCE.json` names (raises on a
    marker without source or endpoint)."""
    return sa.chunk_sources(chunks)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--cache-dir", default=str(HERE.parent / "data" / "receipts"))
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None,
                    help="use only the newest N completed chunks (always a pilot)")
    ap.add_argument("--min-coverage", type=float, default=sa.DEFAULT_MIN_COVERAGE)
    ap.add_argument("--of-record", action="store_true",
                    help="the pull has stopped and this is the run of record")
    ap.add_argument("--offline", action="store_true", help="receipts from the cache only")
    ap.add_argument("--plan-out", default=None,
                    help="write what a run needs (receipts to read, accounts whose transfers E5 "
                         "reads) to this file and stop; nothing is asked of any endpoint")
    a = ap.parse_args(argv)
    if a.of_record and a.limit_chunks:
        ap.error("--of-record and --limit-chunks exclude each other")
    chain_dir = Path(a.approvals_dir) / a.chain
    endpoints = RECEIPT_ENDPOINTS.get(a.chain) or [e.url for e in acct.ENDPOINT_TABLE.get(a.chain, [])]
    cache_path = Path(a.cache_dir) / f"{a.chain}.jsonl"

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    if a.plan_out:
        p = plan(a.chain, chain_dir, Path(a.results_dir), status_fn, a.labels, a.workers)
        p["manifest"] = manifest(chain_dir)
        p["generated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        Path(a.plan_out).write_text(json.dumps(p) + "\n")
        print(f"{a.chain}: plan of {len(p['lookups']):,} receipts, {len(p['owners']):,} owners, "
              f"{len(p['spenders']):,} spenders -> {a.plan_out}")
        return 0

    def receipts_fn(hashes):
        have, stats = fetch_receipts(hashes, endpoints, receipt_call, cache_path, a.offline)
        stats["audit"] = ({"sampled": 0, "checked": 0, "not_checked": 0, "contradicted": 0,
                           "note": "offline"} if a.offline
                          else audit_receipts(have, endpoints, receipt_call))
        stats["endpoints"] = endpoints
        return have, stats

    result = run(a.chain, chain_dir, Path(a.results_dir), status_fn, receipts_fn, a.labels,
                 a.workers, a.limit_chunks, a.min_coverage)
    win = sa.recent_window(chain_dir, a.limit_chunks)
    result["window"]["chunks_by_source"] = chunk_sources(win["chunks"])
    result["run_status"] = "of record" if a.of_record else "pilot"
    out_dir = Path(a.out_dir)
    sa_path = out_dir / sa.artefact_name(a.chain, a.labels, result["window"]["blocks"],
                                         not a.of_record, True)
    sa_artefact = json.loads(sa_path.read_text()) if sa_path.exists() else None
    result["validation"] = validate(result, sa_artefact, a.of_record)
    result["manifest"] = manifest(chain_dir)
    out = out_dir / artefact_name(a.chain, a.labels, result["window"]["blocks"], not a.of_record,
                                  result["validation"]["ok"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    f = result["forged_pairs"]
    print(f"{a.chain} [{result['run_status']}] window {result['window']['blocks']}: validation "
          f"{'ok' if result['validation']['ok'] else 'FAILED'}; {f['pairs']:,} forged pairs of "
          f"{result['candidates']['pairs']:,} candidates, {f['kept_in_raw']:,} of them in the raw "
          f"output; lower bound {result['reading_lower_bound']}, upper bound "
          f"{result['reading_upper_bound']}, verdict: {result['verdict']} -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
