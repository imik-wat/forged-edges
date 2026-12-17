#!/usr/bin/env python3
"""Pull Approval logs with `eth_getLogs` from a public full node, in the chunk grid and the file
format of `fetch_approvals.py`, so that a second source can work on the old part of the history
while the HyperSync pull works on the recent part.

Why
---
The HyperSync token allows 15 requests a minute and the server ends a request after about 9,500
logs, whatever the client asks for (measured 2026-11-17 with two requests). A full Arbitrum history
does not fit into the time available. Arbitrum's public endpoint answers `eth_getLogs` for the
whole history at about 4,800 logs a second on one connection (measured the same day), three to four
times the effective HyperSync rate. It refuses a query that matches 10,000 logs or more and one
that spans more than 30,000 blocks.

What it does
------------
For each chunk of the grid that is not on disk it asks for the logs with the Approval topic in
consecutive block ranges, halves a range that the endpoint refuses as too large, and writes
`logs.parquet` and `blocks.parquet` with the columns and types of the HyperSync chunks. The chunk
is built in a staging directory and moved into the corpus in one step, complete and with `_DONE`,
so the HyperSync pull (which deletes an unfinished chunk directory before it starts one) never
sees a partial chunk. `_SOURCE.json` in the chunk records where it came from.

Order: `--gap` chunks below the lowest chunk that HyperSync has started, downwards to the first
block, then from that starting point upwards. A chunk is never placed within `--keep-away` chunks
of the HyperSync position, and an existing directory is never overwritten.

Checks (each one loud)
----------------------
* A response with LOG_LIMIT logs or more is never accepted, whatever the endpoint says: the range
  is halved. A single block above the limit raises.
* Every log must carry the Approval topic, lie inside the range asked for and not be marked
  `removed`; anything else raises.
* Rows must be strictly increasing in (block, log index) over the whole chunk, and the number of
  rows written must equal the number received.
* Audit: AUDIT_RANGES ranges of AUDIT_BLOCKS blocks per chunk are asked again from a second
  endpoint and compared log by log. A difference fails the chunk, and so does an audit in which
  no range could be checked.
* A chunk that fails any check is not placed: it stays in staging without `_DONE`, is listed in
  the run's summary, and the exit status is 1. The run goes on with the next chunk and stops
  after MAX_FAILED_CHUNKS_IN_A_ROW failures in a row. The HyperSync pull will reach such a chunk
  and pull it itself.
* `--compare <first block>` pulls a chunk that is already on disk into staging and compares the
  two row by row, logs and blocks. Nothing is placed. This is the test that the two sources agree.

Inputs: chain key; the Transfer corpus for the block grid (as `fetch_approvals.py`).
Outputs: `<raw-dir>/<chain>/chunk_<from>_<to>/{logs.parquet, blocks.parquet, _SOURCE.json, _DONE}`;
a chunk without Approval logs has no parquet files, as in the HyperSync pull.
Side effects: staging under `--staging-dir`/pid<process id> (external drive), one tree per
process so that two processes never write the same directory; removed chunk by chunk.
Failure modes: endpoint errors are retried with a growing pause, MAX_FAILURES times in a row, then
raise; the chunk in work stays in staging without `_DONE` and is redone on the next run.
Complexity: one request per range; memory O(BATCH_ROWS) plus one entry per block with a log.
Network: public JSON-RPC only; requests carry block ranges and a topic, nothing else.
Limitations: NO BLOCK TIMESTAMPS. The public endpoint returns 0x0 in the `blockTimestamp` field
of a log (found by the first `--compare` run, 2026-11-17), so `blocks.parquet` of a chunk from this
source lists the blocks with a null timestamp and `_SOURCE.json` counts the logs concerned. The
heuristics do not read timestamps; a date for a block has to be asked for separately. One connection per process; a
second process may run with `--stride 2 --offset 1` on the other half of the chunks.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import random
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
for p in (str(HERE), str(REPO / "analysis")):
    if p not in sys.path:
        sys.path.insert(0, p)

APPROVAL_TOPIC0 = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
DEFAULT_CHUNK_BLOCKS = 1_000_000            # the grid of fetch_approvals.py
# Per chain: the endpoint that serves long ranges, a second provider for the audit and, where it
# differs from MAX_RANGE_BLOCKS, the longest block range the bulk endpoint accepts ("max_range").
# Optimism, measured 2026-11-18: mainnet.optimism.io refuses more than 10,000 blocks ("eth_getLogs
# is limited to a 10,000 range", HTTP 413) and a response above roughly 5 MB ("backend response too
# large", HTTP 400; 6,120 logs passed, about 9,300 did not); it does not compress; it gives a block
# timestamp for recent blocks and none for old ones. optimism.drpc.org answers ten-block ranges.
# Base, measured 2026-11-23 (docs/EXPERIMENT_BREADTH.md, section 9; probes in
# forged_edges_runs/base/endpoint_probe/): of the public endpoints only base.gateway.tenderly.co
# answers long log ranges, at most 1,000 blocks and 20,000 logs per query without a key, about
# 2,700 logs a second; tenderly, base.drpc.org and blastapi returned exactly the Transfer logs of
# the HyperSync corpus on disk for three 10-block ranges (old, middle, recent). mainnet.base.org
# answers HTTP 429, publicnode wants an address, 1rpc is pruned below block 52,000,000.
ENDPOINTS = {"arbitrum-one": {"bulk": "https://arb1.arbitrum.io/rpc",
                              "audit": "https://arbitrum-one.public.blastapi.io"},
             "optimism": {"bulk": "https://mainnet.optimism.io",
                          "audit": "https://optimism.drpc.org", "max_range": 10_000},
             "base": {"bulk": "https://base.gateway.tenderly.co",
                      "audit": "https://base-mainnet.public.blastapi.io", "max_range": 1_000}}
LOG_LIMIT = 10_000                # the bulk endpoint refuses a query that matches this many logs
MAX_RANGE_BLOCKS = 30_000         # and one that spans more blocks than this (Arbitrum)
TARGET_LOGS = 5_000               # aimed at per request, half the limit
START_RANGE_BLOCKS = 2_000
MIN_INTERVAL_SECONDS = 0.35       # at most about three requests a second from one process
MAX_FAILURES = 10
BACKOFF_SECONDS, BACKOFF_CAP_SECONDS = 2.0, 120.0
BATCH_ROWS = 200_000
AUDIT_RANGES, AUDIT_BLOCKS, AUDIT_SEED = 12, 10, 20261117
DEFAULT_GAP, DEFAULT_KEEP_AWAY = 110, 2
MAX_FAILED_CHUNKS_IN_A_ROW = 3
DEFAULT_STAGING = Path("/Volumes/Crucial X9/forged_edges_runs/rpc_staging")
USER_AGENT = "Mozilla/5.0"
TOO_MANY_MARKS = ("exceeds limit", "more than", "are allowed", "too large", "too many",
                  "timeout", "timed out", "response size", "limited to")


class TooMany(Exception):
    """The endpoint refused the range as too wide or as matching too many logs."""


class Transient(Exception):
    """An error that says nothing about the range: rate limit, network, server."""


# ================================================================================================
# Requests
# ================================================================================================
def http_get_logs(url: str, lo: int, hi: int, timeout: float = 90.0) -> list[dict]:
    """Logs with the Approval topic in blocks [lo, hi) from one endpoint.

    Raises TooMany when the endpoint refuses the range, Transient on any other failure.
    """
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getLogs",
                       "params": [{"fromBlock": hex(lo), "toBlock": hex(hi - 1),
                                   "topics": [APPROVAL_TOPIC0]}]}).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json", "User-Agent": USER_AGENT, "Accept-Encoding": "gzip"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            if r.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
        out = json.loads(raw)
    except urllib.error.HTTPError as exc:
        text = _readable(exc.read())
        if exc.code in (400, 413) and any(m in text.lower() for m in TOO_MANY_MARKS):
            raise TooMany(text) from exc
        raise Transient(f"HTTP {exc.code}: {text[:120]}") from exc
    except Exception as exc:                       # network, timeout, bad JSON, bad gzip
        raise Transient(f"{type(exc).__name__}: {str(exc)[:160]}") from exc
    if isinstance(out, dict) and isinstance(out.get("result"), list):
        return out["result"]
    message = json.dumps(out.get("error") if isinstance(out, dict) else out)[:300]
    if any(m in message.lower() for m in TOO_MANY_MARKS):
        raise TooMany(message)
    raise Transient(message)


def _readable(body: bytes) -> str:
    """The first 300 characters of an error body, un-gzipped when it is gzip."""
    if body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except Exception:
            return "(unreadable gzip body)"
    return body[:300].decode("utf-8", "replace")


def _to_stderr(*message) -> None:
    print(*message, file=sys.stderr, flush=True)


def with_retries(call, lo: int, hi: int, sleep=time.sleep, max_failures: int = MAX_FAILURES,
                 log=_to_stderr) -> list[dict]:
    """`call(lo, hi)` with a growing pause after a Transient error. TooMany passes through.
    Raises RuntimeError after `max_failures` Transient errors in a row."""
    pause = BACKOFF_SECONDS
    for attempt in range(1, max_failures + 1):
        try:
            return call(lo, hi)
        except Transient as exc:
            if attempt == max_failures:
                raise RuntimeError(f"blocks [{lo:,}, {hi:,}): {max_failures} failures in a row, "
                                   f"last: {exc}") from exc
            log(f"  blocks [{lo:,}, {hi:,}) failed ({attempt}): {exc}; pause {pause:.0f}s")
            sleep(pause)
            pause = min(pause * 2, BACKOFF_CAP_SECONDS)
    raise AssertionError("unreachable")


# ================================================================================================
# Rows
# ================================================================================================
def row_of(log: dict, lo: int, hi: int) -> tuple:
    """(block, log index, transaction hash, address, data, topic0, topic1, topic2, timestamp or
    None) of one log, lower case as HyperSync writes it. A `blockTimestamp` that is absent or zero
    gives None: the public endpoint fills the field with 0x0 (seen 2026-11-17), and a zero must
    never reach the disk as a time. Raises ValueError on a log that is not an Approval log of
    blocks [lo, hi) or that is marked removed."""
    topics = [t.lower() for t in log["topics"]]
    block = int(log["blockNumber"], 16)
    if not topics or topics[0] != APPROVAL_TOPIC0:
        raise ValueError(f"log without the Approval topic in block {block}")
    if not lo <= block < hi:
        raise ValueError(f"log of block {block} outside the range [{lo}, {hi})")
    if log.get("removed"):
        raise ValueError(f"log marked removed in block {block}")
    ts = log.get("blockTimestamp")
    stamp = None if ts is None or int(ts, 16) == 0 else hex(int(ts, 16))      # 0x0 is a placeholder
    return (block, int(log["logIndex"], 16), log["transactionHash"].lower(), log["address"].lower(),
            log["data"].lower(), topics[0], topics[1] if len(topics) > 1 else None,
            topics[2] if len(topics) > 2 else None, stamp)


def next_span(span: int, n_logs: int, max_span: int = MAX_RANGE_BLOCKS) -> int:
    """Block span for the next request, aimed at TARGET_LOGS, at most doubled and at most
    `max_span`."""
    if n_logs == 0:
        want = span * 2
    else:
        want = min(span * 2, max(1, span * TARGET_LOGS // n_logs))
    return max(1, min(max_span, want))


def fetch_ranges(call, lo: int, hi: int, span: int = START_RANGE_BLOCKS, pace=None,
                 max_span: int = MAX_RANGE_BLOCKS):
    """Yield (first block, end block, logs) for consecutive ranges that tile [lo, hi) exactly.

    `call(lo, hi) -> list of logs`, raising TooMany when a range is refused. A range is halved on
    TooMany and when it returns LOG_LIMIT logs or more; a single block that cannot be had raises
    RuntimeError. `pace()` is called before every request. No request spans more than `max_span`
    blocks.
    """
    pos = lo
    span = max(1, min(span, max_span))
    while pos < hi:
        width = min(span, hi - pos)
        if pace:
            pace()
        try:
            logs = call(pos, pos + width)
            if len(logs) >= LOG_LIMIT:
                raise TooMany(f"{len(logs)} logs returned, at or above the limit of {LOG_LIMIT}")
        except TooMany as exc:
            if width == 1:
                raise RuntimeError(f"block {pos:,} alone is refused: {exc}") from exc
            span = max(1, width // 2)
            continue
        yield pos, pos + width, logs
        pos += width
        span = next_span(width, len(logs), max_span)


# ================================================================================================
# Chunk on disk
# ================================================================================================
def _schemas():
    import pyarrow as pa
    logs = pa.schema([("log_index", pa.uint64()), ("transaction_hash", pa.string()),
                      ("block_number", pa.uint64()), ("address", pa.string()),
                      ("data", pa.string()), ("topic0", pa.string()), ("topic1", pa.string()),
                      ("topic2", pa.string())])
    blocks = pa.schema([("number", pa.uint64()), ("timestamp", pa.string())])
    return logs, blocks


def write_chunk(stage: Path, ranges, batch_rows: int = BATCH_ROWS) -> dict:
    """Write the logs of `ranges` (an iterable of (lo, hi, logs)) to `stage` in the HyperSync
    layout and return the counts. Raises ValueError when the rows are not strictly increasing in
    (block, log index) or a log fails `row_of`. A chunk without logs gets no parquet file."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    log_schema, block_schema = _schemas()
    stage.mkdir(parents=True, exist_ok=True)
    writer, buf, last = None, [], (-1, -1)
    stamps: dict[int, str | None] = {}
    received = written = calls = no_stamp = 0

    def flush():
        nonlocal writer, buf, written
        if not buf:
            return
        cols = list(zip(*buf))
        table = pa.table({"log_index": pa.array(cols[1], pa.uint64()),
                          "transaction_hash": pa.array(cols[2], pa.string()),
                          "block_number": pa.array(cols[0], pa.uint64()),
                          "address": pa.array(cols[3], pa.string()),
                          "data": pa.array(cols[4], pa.string()),
                          "topic0": pa.array(cols[5], pa.string()),
                          "topic1": pa.array(cols[6], pa.string()),
                          "topic2": pa.array(cols[7], pa.string())}, schema=log_schema)
        if writer is None:
            writer = pq.ParquetWriter(stage / "logs.parquet", log_schema, compression="snappy")
        writer.write_table(table)
        written += len(buf)
        buf = []

    try:
        for lo, hi, logs in ranges:
            calls += 1
            received += len(logs)
            for row in sorted((row_of(g, lo, hi) for g in logs), key=lambda r: (r[0], r[1])):
                key = (row[0], row[1])
                if key <= last:
                    raise ValueError(f"rows not strictly increasing at block {row[0]}, "
                                     f"log index {row[1]}")
                last = key
                if row[8] is None:
                    no_stamp += 1
                    stamps.setdefault(row[0], None)
                else:
                    if stamps.get(row[0]) not in (None, row[8]):
                        raise ValueError(f"two timestamps for block {row[0]}")
                    stamps[row[0]] = row[8]
                buf.append(row)
            if len(buf) >= batch_rows:
                flush()
        flush()
    finally:
        if writer is not None:
            writer.close()
    if written != received:
        raise ValueError(f"{received} logs received, {written} written")
    if written:
        numbers = sorted(stamps)
        pq.write_table(pa.table({"number": pa.array(numbers, pa.uint64()),
                                 "timestamp": pa.array([stamps[n] for n in numbers], pa.string())},
                                schema=block_schema), stage / "blocks.parquet", compression="snappy")
    return {"rows": written, "requests": calls, "blocks_with_logs": len(stamps),
            "logs_without_timestamp": no_stamp}


def keys_on_disk(chunk: Path, lo: int, hi: int) -> set:
    """(block, log index, transaction hash) of the chunk's logs in blocks [lo, hi)."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq
    lp = chunk / "logs.parquet"
    if not lp.exists():
        return set()
    t = pq.read_table(lp, columns=["block_number", "log_index", "transaction_hash"],
                      filters=[("block_number", ">=", lo), ("block_number", "<", hi)])
    t = t.filter(pc.and_(pc.greater_equal(t["block_number"], lo), pc.less(t["block_number"], hi)))
    return set(zip(t["block_number"].to_pylist(), t["log_index"].to_pylist(),
                   t["transaction_hash"].to_pylist()))


def audit_ranges(c0: int, c1: int, n: int = AUDIT_RANGES, width: int = AUDIT_BLOCKS,
                 seed: int = AUDIT_SEED) -> list[tuple[int, int]]:
    """n block ranges of `width` blocks inside [c0, c1), fixed by the seed and the chunk."""
    if c1 - c0 <= width:
        return [(c0, c1)]
    rng = random.Random(seed * 1_000_003 + c0)
    starts = sorted({rng.randrange(c0, c1 - width + 1) for _ in range(n)})
    return [(s, s + width) for s in starts]


def audit_chunk(chunk: Path, c0: int, c1: int, call, n: int = AUDIT_RANGES,
                width: int = AUDIT_BLOCKS) -> dict:
    """Ask a second endpoint for a few short ranges and compare with the chunk, log by log.

    `call(lo, hi) -> list of logs` (Transient or TooMany means the range could not be checked).
    Raises RuntimeError on any difference and when no range could be checked.
    """
    checked = unavailable = logs = 0
    for lo, hi in audit_ranges(c0, c1, n, width):
        try:
            got = call(lo, hi)
        except (Transient, TooMany, RuntimeError):
            unavailable += 1
            continue
        theirs = {(int(g["blockNumber"], 16), int(g["logIndex"], 16), g["transactionHash"].lower())
                  for g in got}
        ours = keys_on_disk(chunk, lo, hi)
        if theirs != ours:
            raise RuntimeError(f"audit: blocks [{lo:,}, {hi:,}) differ: {len(ours)} logs in the "
                               f"chunk, {len(theirs)} from the second endpoint")
        checked += 1
        logs += len(ours)
    if checked == 0:
        raise RuntimeError(f"audit: none of {unavailable} ranges of chunk [{c0:,}, {c1:,}) could "
                           f"be checked on the second endpoint")
    return {"ranges_checked": checked, "ranges_unavailable": unavailable, "logs_compared": logs,
            "differences": 0}


def compare_chunks(a: Path, b: Path) -> dict:
    """Row-by-row comparison of two chunk directories (logs and blocks), after sorting by block
    and log index. Timestamps are compared as numbers and only for the blocks where both
    directories have one; the number compared and the number missing on either side are reported.
    `identical` means: same logs in every column, same blocks, no two different timestamps."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    out = {"identical": True, "differences": []}
    for name, keys in (("logs.parquet", [("block_number", "ascending"), ("log_index", "ascending")]),
                       ("blocks.parquet", [("number", "ascending")])):
        pa_, pb_ = a / name, b / name
        if pa_.exists() != pb_.exists():
            out["identical"] = False
            out["differences"].append(f"{name}: present in one directory only")
            continue
        if not pa_.exists():
            out[name] = {"rows": 0}
            continue
        ta, tb = pq.read_table(pa_), pq.read_table(pb_)
        out[name] = {"rows_first": ta.num_rows, "rows_second": tb.num_rows}
        if sorted(ta.column_names) != sorted(tb.column_names) or ta.num_rows != tb.num_rows:
            out["identical"] = False
            out["differences"].append(f"{name}: columns or row counts differ")
            continue
        ta = ta.sort_by(keys)
        tb = tb.sort_by(keys).select(ta.column_names)
        for col in ta.column_names:
            ca, cb = ta[col].combine_chunks(), tb[col].combine_chunks()
            if col == "timestamp":
                both = [(int(x, 16), int(y, 16)) for x, y in zip(ca.to_pylist(), cb.to_pylist())
                        if x is not None and y is not None]
                out[name]["timestamps_compared"] = len(both)
                out[name]["timestamps_missing_in_either"] = ta.num_rows - len(both)
                same = all(x == y for x, y in both)
            else:
                same = ca.equals(cb.cast(ca.type))
            if not same:
                out["identical"] = False
                out["differences"].append(f"{name}: column {col} differs")
    return out


# ================================================================================================
# Plan
# ================================================================================================
def chunk_dir(root: Path, c0: int, c1: int) -> Path:
    return root / f"chunk_{c0:012d}_{c1:012d}"


def hypersync_low(chain_out: Path, chunks: list[tuple[int, int]]) -> int:
    """First block of the lowest chunk that the HyperSync pull has started or finished: a chunk
    directory without `_SOURCE.json`. The chain end when there is none."""
    started = [c0 for c0, c1 in chunks
               if chunk_dir(chain_out, c0, c1).is_dir()
               and not (chunk_dir(chain_out, c0, c1) / "_SOURCE.json").exists()]
    return min(started) if started else chunks[-1][1]


def plan_order(chunks: list[tuple[int, int]], low: int, gap: int) -> list[tuple[int, int]]:
    """Chunks below the HyperSync position in the order of work: from `gap` chunks below it down
    to the first block, then from there up to the position."""
    below = [c for c in chunks if c[1] <= low]
    if not below:
        return []
    start = max(0, len(below) - 1 - gap)
    return list(reversed(below[:start + 1])) + below[start + 1:]


def may_place(c1: int, low: int, keep_away: int, chunk_blocks: int) -> bool:
    """A chunk may be placed only if it ends at least `keep_away` chunks below the HyperSync
    position."""
    return c1 <= low - keep_away * chunk_blocks


def script_hash() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def pull_chunk(c0: int, c1: int, stage: Path, bulk, audit, pace=None, log=print,
               max_span: int = MAX_RANGE_BLOCKS) -> dict:
    """Pull one chunk into `stage` (emptied first), audit it and write `_SOURCE.json` and `_DONE`.
    `bulk(lo, hi)` and `audit(lo, hi)` return lists of logs; `max_span` is the longest block range
    asked of `bulk`. Raises on any failed check; the staging directory then has no `_DONE`."""
    if stage.exists():
        shutil.rmtree(stage)
    t0 = time.time()
    counts = write_chunk(stage, fetch_ranges(bulk, c0, c1, pace=pace, max_span=max_span))
    counts["audit"] = audit_chunk(stage, c0, c1, audit)
    counts["seconds"] = round(time.time() - t0, 1)
    return counts


def staged_rows(stage: Path) -> int:
    """Rows of the logs file in a staging chunk, from the file itself; 0 when there is none."""
    import pyarrow.parquet as pq
    lp = stage / "logs.parquet"
    return pq.ParquetFile(lp).metadata.num_rows if lp.exists() else 0


def place(stage: Path, target: Path) -> bool:
    """Move a finished staging chunk into the corpus. Never overwrites: returns False when the
    target exists. The staging chunk must carry `_DONE`, so the corpus never sees a partial one."""
    if not (stage / "_DONE").exists():
        raise RuntimeError(f"{stage} has no _DONE; refusing to place it")
    if target.exists():
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    stage.rename(target)
    return True


def run(chain: str, chunks: list[tuple[int, int]], chain_out: Path, staging: Path, bulk, audit,
        endpoints: dict, gap: int = DEFAULT_GAP, keep_away: int = DEFAULT_KEEP_AWAY,
        chunk_blocks: int = DEFAULT_CHUNK_BLOCKS, stride: int = 1, offset: int = 0,
        deadline=None, max_chunks: int | None = None, pace=None, past_deadline=None,
        log=print, max_failed_in_a_row: int = MAX_FAILED_CHUNKS_IN_A_ROW) -> dict:
    """Work through the chunk plan. Returns the counts of chunks placed, skipped and left to HyperSync,
    and the chunks that failed a check. A failed chunk is not placed (its staging directory stays,
    without `_DONE`) and the run goes on; `max_failed_in_a_row` failures in a row stop it."""
    order = plan_order(chunks, hypersync_low(chain_out, chunks), gap)
    stats = {"placed": 0, "already_there": 0, "left_to_hypersync": 0, "rows": 0, "failed": []}
    failed_in_a_row = 0
    index = {c: i for i, c in enumerate(chunks)}
    for c0, c1 in order:
        if index[(c0, c1)] % stride != offset:
            continue
        target = chunk_dir(chain_out, c0, c1)
        if target.exists():
            stats["already_there"] += 1
            continue
        if past_deadline and past_deadline(deadline):
            log(f"{chain}: deadline reached; stopping")
            break
        if max_chunks is not None and stats["placed"] >= max_chunks:
            break
        if not may_place(c1, hypersync_low(chain_out, chunks), keep_away, chunk_blocks):
            stats["left_to_hypersync"] += 1
            continue
        stage = chunk_dir(staging / chain, c0, c1)
        try:
            counts = pull_chunk(c0, c1, stage, bulk, audit, pace, log,
                                max_span=endpoints.get("max_range", MAX_RANGE_BLOCKS))
        except (RuntimeError, ValueError) as exc:
            stats["failed"].append({"chunk": [c0, c1], "error": str(exc)[:300]})
            failed_in_a_row += 1
            log(f"{chain}: chunk [{c0:,}..{c1:,}) FAILED a check and is not placed: {exc}")
            if failed_in_a_row >= max_failed_in_a_row:
                log(f"{chain}: {failed_in_a_row} chunks failed in a row; stopping")
                break
            continue
        if staged_rows(stage) != counts["rows"]:
            stats["failed"].append({"chunk": [c0, c1], "error": "the staged file does not hold "
                                    f"the {counts['rows']} rows received"})
            failed_in_a_row += 1
            log(f"{chain}: chunk [{c0:,}..{c1:,}) FAILED: staged file and received rows differ")
            if failed_in_a_row >= max_failed_in_a_row:
                break
            continue
        failed_in_a_row = 0
        (stage / "_SOURCE.json").write_text(json.dumps({
            "source": "eth_getLogs", "endpoint": endpoints["bulk"],
            "audit_endpoint": endpoints["audit"], "chunk": [c0, c1], **counts,
            "script_sha256": script_hash(),
            "pulled_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, indent=1) + "\n")
        (stage / "_DONE").write_text("ok\n")
        low = hypersync_low(chain_out, chunks)
        if may_place(c1, low, keep_away, chunk_blocks) and place(stage, target):
            stats["placed"] += 1
            stats["rows"] += counts["rows"]
            log(f"{chain}: chunk [{c0:,}..{c1:,}) placed: {counts['rows']:,} rows, "
                f"{counts['requests']} requests, {counts['seconds']:.0f}s, audit "
                f"{counts['audit']['ranges_checked']} ranges")
        else:
            stats["left_to_hypersync"] += 1
            shutil.rmtree(stage)
            log(f"{chain}: chunk [{c0:,}..{c1:,}) not placed (HyperSync position {low:,})")
    return stats


def make_pace(min_interval: float = MIN_INTERVAL_SECONDS, clock=time.time, sleep=time.sleep):
    """A function that sleeps so that two calls are at least `min_interval` apart."""
    state = {"last": 0.0}

    def pace():
        wait = state["last"] + min_interval - clock()
        if wait > 0:
            sleep(wait)
        state["last"] = clock()
    return pace


def main(argv=None) -> int:
    import fetch_approvals as fa                       # the same grid and deadline rules
    from src.fetch_hypersync import plan_chunks

    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("chain", choices=sorted(ENDPOINTS))
    ap.add_argument("--transfer-dir", default=None)
    ap.add_argument("--raw-dir", default=str(REPO / "data" / "raw" / "hypersync_approvals"))
    ap.add_argument("--staging-dir", default=str(DEFAULT_STAGING))
    ap.add_argument("--chunk-blocks", type=int, default=DEFAULT_CHUNK_BLOCKS)
    ap.add_argument("--gap", type=int, default=DEFAULT_GAP,
                    help="start this many chunks below the HyperSync position")
    ap.add_argument("--keep-away", type=int, default=DEFAULT_KEEP_AWAY,
                    help="never place a chunk within this many chunks of the HyperSync position")
    ap.add_argument("--stride", type=int, default=1)
    ap.add_argument("--offset", type=int, default=0)
    ap.add_argument("--max-chunks", type=int, default=None)
    ap.add_argument("--deadline-utc", default=None)
    ap.add_argument("--min-interval", type=float, default=MIN_INTERVAL_SECONDS)
    ap.add_argument("--compare", type=int, default=None, metavar="FIRST_BLOCK",
                    help="pull the chunk that starts here into staging and compare it with the "
                         "chunk on disk; nothing is placed")
    a = ap.parse_args(argv)
    if not 0 <= a.offset < a.stride:
        ap.error("--offset must be at least 0 and below --stride")
    tdir = Path(a.transfer_dir) if a.transfer_dir else REPO / "data" / "raw" / "hypersync" / a.chain
    lo, hi = fa.transfer_corpus_range(tdir)
    chunks = plan_chunks(lo, hi, a.chunk_blocks)
    # one staging tree per process: two processes must never write the same directory
    chain_out, staging = Path(a.raw_dir) / a.chain, Path(a.staging_dir) / f"pid{os.getpid()}"
    ep = ENDPOINTS[a.chain]
    pace = make_pace(a.min_interval)

    def bulk(x, y):
        return with_retries(lambda p, q: http_get_logs(ep["bulk"], p, q), x, y)

    def audit(x, y):
        return with_retries(lambda p, q: http_get_logs(ep["audit"], p, q), x, y, max_failures=4)

    if a.compare is not None:
        match = [c for c in chunks if c[0] == a.compare]
        if not match:
            ap.error(f"no chunk starts at block {a.compare}")
        c0, c1 = match[0]
        existing = chunk_dir(chain_out, c0, c1)
        if not (existing / "_DONE").exists():
            ap.error(f"chunk [{c0}, {c1}) is not complete on disk")
        stage = chunk_dir(staging / (a.chain + "_compare"), c0, c1)
        counts = pull_chunk(c0, c1, stage, bulk, audit, pace,
                            max_span=ep.get("max_range", MAX_RANGE_BLOCKS))
        result = compare_chunks(existing, stage)
        print(json.dumps({"chunk": [c0, c1], "pulled": counts, "comparison": result}, indent=1))
        shutil.rmtree(stage)
        return 0 if result["identical"] else 1

    print(f"{a.chain}: {len(chunks)} chunks in the grid; HyperSync position "
          f"{hypersync_low(chain_out, chunks):,}; gap {a.gap}, keep-away {a.keep_away}, "
          f"stride {a.stride}/{a.offset}", flush=True)
    stats = run(a.chain, chunks, chain_out, staging, bulk, audit, ep, a.gap, a.keep_away,
                a.chunk_blocks, a.stride, a.offset, fa.parse_deadline(a.deadline_utc),
                a.max_chunks, pace, fa.past_deadline,
                log=lambda *m: print(*m, flush=True))
    print(f"{a.chain}: {json.dumps(stats)}", flush=True)
    return 1 if stats["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
