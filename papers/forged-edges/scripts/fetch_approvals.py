#!/usr/bin/env python3
"""Pull every `Approval(address,address,uint256)` log of a chain from Envio HyperSync to parquet.

Purpose
-------
Victor's self-authorization heuristic (FC 2020, Section 5.3) runs on Approval events, which the
repository's corpus does not hold: `analysis/src/fetch_hypersync.py` pulls Transfer logs only. This
script pulls the Approval logs with the same client, the same columns and the same block grid, so
that the two corpora cover exactly the same blocks.

What it pulls: a broad scan on topic0 only, with no contract allowlist. That is deliberate. The
heuristic as published disregards "the type of token", and the question under test is what records
from arbitrary emitters do to it. ERC-721 approvals share the topic0 and arrive with empty `data`;
they are kept and separated downstream, as for Transfer.

Inputs: chain key; HYPERSYNC_BEARER_TOKEN in the environment (from `.env`, never printed).
Outputs: `<raw-dir>/<chain>/chunk_<from>_<to>/{logs,blocks}.parquet` plus `_DONE` per chunk, and
`_CHAIN_DONE` when every chunk is complete. Resumable: completed chunks are skipped.
Block range: taken from the Transfer corpus (first chunk start to last chunk end), and it raises if
that corpus is missing or has an incomplete chunk, so the two corpora cannot silently diverge.

Throughput (measured 2026-11-16): the token allows 15 requests a minute and a request returns
about 10,000 log rows whatever columns are selected, so a full Arbitrum history (491.7 M blocks) is
a pull of three to four days. Hence `--newest-first` (the poisoning era is pulled first, and a
pull stopped early still leaves a contiguous recent window) and a default chunk of one million
blocks (a chunk is lost if the pull stops inside it). `window.json` records what is on disk.

Unattended use: `--deadline-utc` stops the pull before a chunk that would start after the given
time (a chunk already running is finished, so the overrun is at most one chunk). A failed chunk is
retried after a pause, up to MAX_CONSECUTIVE_FAILURES times in a row, because a three-day pull
will meet transient network errors and a detached process has nobody to restart it.

Failure modes: missing token (exit 2); Transfer corpus absent or incomplete (raises); network
errors propagate from the client and leave the current chunk without `_DONE`, so a re-run redoes it.
Dependencies: `hypersync`, `analysis/src/fetch_hypersync.py`. Network: Envio HyperSync only.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO / "analysis") not in sys.path:
    sys.path.insert(0, str(REPO / "analysis"))

import hypersync  # noqa: E402
from hypersync import FieldSelection, HexOutput, LogSelection, Query, StreamConfig  # noqa: E402

from src.fetch_hypersync import (BLOCK_FIELDS, CHAIN_ENDPOINTS, LOG_FIELDS, make_client,  # noqa: E402
                                 plan_chunks)

APPROVAL_SIGNATURE = "Approval(address,address,uint256)"
APPROVAL_TOPIC0 = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
DEFAULT_CHUNK_BLOCKS = 1_000_000
MAX_CONSECUTIVE_FAILURES = 20
RETRY_PAUSE_SECONDS = 120


def transfer_corpus_range(transfer_dir: Path) -> tuple[int, int]:
    """[first block, end block) of the Transfer corpus, from its chunk directory names.

    Raises if there is no chunk, if a chunk lacks `_DONE`, or if the chunks are not contiguous.
    """
    chunks = sorted(p for p in transfer_dir.glob("chunk_*") if p.is_dir())
    if not chunks:
        raise RuntimeError(f"no Transfer chunk under {transfer_dir}")
    bounds = []
    for c in chunks:
        if not (c / "_DONE").exists():
            raise RuntimeError(f"Transfer chunk {c.name} is incomplete")
        _, lo, hi = c.name.split("_")
        bounds.append((int(lo), int(hi)))
    for (_, hi), (lo, _) in zip(bounds, bounds[1:]):
        if hi != lo:
            raise RuntimeError(f"Transfer chunks are not contiguous at block {hi:,}")
    return bounds[0][0], bounds[-1][1]


def approval_query(from_block: int, to_block: int) -> Query:
    topic0 = hypersync.signature_to_topic0(APPROVAL_SIGNATURE)
    if topic0.lower() != APPROVAL_TOPIC0:
        raise RuntimeError(f"unexpected topic0 for {APPROVAL_SIGNATURE}: {topic0}")
    return Query(from_block=from_block, to_block=to_block,
                 logs=[LogSelection(topics=[[topic0]])],
                 field_selection=FieldSelection(log=LOG_FIELDS, block=BLOCK_FIELDS))


def completed_window(chain_out: Path, chunks: list[tuple[int, int]]) -> dict:
    """What is on disk: completed chunks, and the longest run of them that ends at the chain end."""
    done = [(c0, c1) for c0, c1 in chunks
            if (chain_out / f"chunk_{c0:012d}_{c1:012d}" / "_DONE").exists()]
    lo = hi = chunks[-1][1]
    for c0, c1 in reversed(chunks):
        if (c0, c1) not in done:
            break
        lo = c0
    return {"chunks_total": len(chunks), "chunks_done": len(done),
            "contiguous_recent_window": [lo, hi], "complete": len(done) == len(chunks)}


def parse_deadline(text: str | None):
    """An ISO-8601 UTC time such as 2026-11-19T16:30:00Z -> aware datetime; None stays None.
    Raises ValueError on anything without an explicit UTC marker, so that a local time is never
    read as UTC by accident."""
    import datetime as dt
    if text is None:
        return None
    if not text.endswith("Z"):
        raise ValueError("deadline must be UTC and end in Z, e.g. 2026-11-19T16:30:00Z")
    return dt.datetime.fromisoformat(text[:-1]).replace(tzinfo=dt.timezone.utc)


def past_deadline(deadline, now=None) -> bool:
    import datetime as dt
    if deadline is None:
        return False
    return (now or dt.datetime.now(dt.timezone.utc)) >= deadline


async def run(chain: str, from_block: int, to_block: int, out_root: Path, token: str,
              chunk_blocks: int, newest_first: bool = False, deadline=None,
              pause_seconds: int = RETRY_PAUSE_SECONDS) -> int:
    import json
    import time
    client = make_client(CHAIN_ENDPOINTS[chain], token)
    config = StreamConfig(hex_output=HexOutput.PREFIXED)
    chunks = plan_chunks(from_block, to_block, chunk_blocks)
    order = list(reversed(chunks)) if newest_first else chunks
    chain_out = out_root / chain
    print(f"{chain}: {len(chunks)} chunk(s) over [{from_block:,}..{to_block:,}), "
          f"{'newest' if newest_first else 'oldest'} first", flush=True)
    for i, (c0, c1) in enumerate(order, 1):
        sub = chain_out / f"chunk_{c0:012d}_{c1:012d}"
        if (sub / "_DONE").exists():
            continue
        if past_deadline(deadline):
            w = completed_window(chain_out, chunks)
            (chain_out / "window.json").write_text(json.dumps(w) + "\n")
            print(f"{chain}: deadline reached; stopping with {w['chunks_done']}/{len(chunks)} "
                  f"chunks, recent window {w['contiguous_recent_window']}", flush=True)
            return 3
        t = time.time()
        failures = 0
        while True:
            if sub.exists():                  # a chunk interrupted earlier: start it again
                for f in sub.iterdir():
                    f.unlink()
            sub.mkdir(parents=True, exist_ok=True)
            try:
                await client.collect_parquet(str(sub), approval_query(c0, c1), config)
                break
            except Exception as exc:          # logged and retried, never swallowed
                failures += 1
                print(f"{chain}: chunk [{c0:,}..{c1:,}) failed ({failures}): "
                      f"{type(exc).__name__}: {str(exc)[:200]}", flush=True)
                if failures >= MAX_CONSECUTIVE_FAILURES:
                    raise
                await asyncio.sleep(pause_seconds)
        (sub / "_DONE").write_text("ok\n")
        (chain_out / "window.json").write_text(json.dumps(completed_window(chain_out, chunks)) + "\n")
        print(f"{chain}: chunk {i}/{len(chunks)} [{c0:,}..{c1:,}) done in {time.time() - t:.0f}s",
              flush=True)
    (chain_out / "_CHAIN_DONE").write_text(f"{from_block} {to_block}\n")
    print(f"{chain}: complete -> {chain_out}", flush=True)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("chain", choices=sorted(CHAIN_ENDPOINTS))
    ap.add_argument("--transfer-dir", default=None,
                    help="Transfer corpus of the chain (default: data/raw/hypersync/<chain>)")
    ap.add_argument("--raw-dir", default=str(REPO / "data" / "raw" / "hypersync_approvals"))
    ap.add_argument("--chunk-blocks", type=int, default=DEFAULT_CHUNK_BLOCKS)
    ap.add_argument("--deadline-utc", default=None,
                    help="do not start a chunk after this time, e.g. 2026-11-19T16:30:00Z")
    ap.add_argument("--newest-first", action="store_true",
                    help="pull the most recent chunks first, so an interrupted pull leaves a "
                         "contiguous recent window")
    a = ap.parse_args(argv)
    token = os.environ.get("HYPERSYNC_BEARER_TOKEN")
    if not token:
        print("ERROR: HYPERSYNC_BEARER_TOKEN not set (source .env).", file=sys.stderr)
        return 2
    tdir = Path(a.transfer_dir) if a.transfer_dir else REPO / "data" / "raw" / "hypersync" / a.chain
    lo, hi = transfer_corpus_range(tdir)
    return asyncio.run(run(a.chain, lo, hi, Path(a.raw_dir), token, a.chunk_blocks,
                           a.newest_first, parse_deadline(a.deadline_utc)))


if __name__ == "__main__":
    raise SystemExit(main())
