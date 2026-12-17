#!/usr/bin/env python3
"""Simple defences beside the attribution rule (experiment E11).

Question
--------
`approval_attribution.py` keeps the candidate pairs of the self-authorization heuristic that the
named owner is shown to have caused (`owner_caused`). A reader will ask whether something simpler
does as well. This script applies four simpler filters to the same candidate pairs, clusters each
with the same heuristic, and compares each with the rule:

  strict            only approvals of a registry token with a positive value (the `strict` arm
                    of `self_authorization.py`). Needs no lookup.
  no_zero_records   drop every Approval record whose value is zero, of any token.
  state_change      keep an Approval record only if allowance(owner, spender) of its token
                    differs between the state before its block and the state after its block
                    (a block-level form of the state-event check that EventSpec, ISSTA 2026,
                    recommends to off-chain consumers).
  state_consistent  keep an Approval record only if allowance(owner, spender) after its block
                    equals the value the record states (the consistency form of the same check).

A pair survives a filter if at least one of its records does. Pairs with a positive registry
record survive every filter by assumption (see Limitations); a fixed sample of them is checked
against the two state filters and reported, without changing any arm.

State lookups
-------------
Two `eth_call allowance(owner, spender)` per record, on the token that emitted it, at block b-1
and at block b (b = the record's block), asked from public archive endpoints and cached. An
answer is a 32-byte word, "empty" (the call returned no data) or "revert"; any other error is
asked again, from the next endpoint. Every request carries two canary calls (totalSupply of a
token known to hold supply, at the lowest and highest block of the request, never below the block
from which the canary holds supply) and the whole answer is refused unless both are positive: a
node without the state of a block can answer zero for everything (one Optimism endpoint answered
an empty list for logs it did not hold). A fixed sample of the cached answers is asked again from
another endpoint and any difference raises. A record whose two answers are not both words gets
"no_answer" and survives neither state filter.

Readings, fixed on 2026-11-19 before any state lookup
-----------------------------------------------------
For each filter, against the rule (`owner_caused`) and against `no_forged`, the comparison rule of
`self_authorization.py` (moves / small / barely on the shares of kept pairs, clustered addresses
and entities that differ). A filter is said to:
  match the rule        if its comparison with `owner_caused` reads barely,
  come close to it      if it reads small,
  differ from it        if it reads moves.
Also stated for each filter, without a threshold: the forged pairs it keeps (among candidates and
in its output), the owner-caused pairs it removes (among candidates and from the raw output), and
the unresolved pairs it keeps. "Admits forged pairs" is said of a filter that keeps at least one
forged candidate pair.
These readings were fixed after the attribution of record had been read (its pair classes are
inputs here) and before any allowance was looked up. They are descriptive; no test is made.
A pilot on the two newest Arbitrum chunks ran after they were written (2026-11-19, artefact in
`forged_edges_runs/arbitrum-one/e11_pilot/`, not a result). Nothing was changed after it but the
sample size and pace of the state audit, to the rate limit of the second endpoint.
The first run of record on Arbitrum (started 2026-11-19) was stopped at 16:33 UTC, before any
output: blastapi's first pass had left 113,717 of 490,618 state points unanswered (its failures
were transient: 200 of them, asked again, were all answered and equal tenderly's answers), and
the old loop handed every such point to tenderly, which answers about 40 points a minute. The
order of the lookups was then changed: each endpoint gets all its passes over the points still
missing (`StateEndpoint.passes`, 20 s apart, each later pass with half the batch of the one
before) before the next endpoint is asked. This changes which endpoint answers a point, not what
is asked or how an answer is read; the answers already cached are kept.
Optimism was added on 2026-11-22, after the Arbitrum run of record had ended (its endpoints and
canary below; probes in `forged_edges_runs/optimism/e11_probe/`). Nothing else was changed, so
the Arbitrum run is unaffected. The first run of record on Optimism (started 2026-11-22 00:36 UTC)
was stopped at 04:47 UTC, before any output, in its first pass over mainnet.optimism.io with
58,124 points answered: the endpoint refused most requests for exceeding its rate. Each endpoint
may since have its own pace (`StateEndpoint.pace`; none is set for Arbitrum), and
mainnet.optimism.io is asked every 2 s. The second run (from 05:00 UTC) was stopped at 05:29
UTC, before any output, with 62,204 points answered in all, so that thirdweb could be asked at
the same time:
endpoints may since form a group whose members share each pass (`fetch_states`), and
mainnet.optimism.io and thirdweb (every 4 s) are one. The third run (from 05:31 UTC) was
stopped at 06:43 UTC, before any output (77,290 points answered in all), because thirdweb had begun to refuse most
requests: members of a group may since have different first blocks (those with a later one
take points from the top of the block order down), and tenderly and drpc joined the group for
post-Bedrock blocks. Answers are unchanged and the cached ones are kept.

Inputs: the Approval window on disk; account kinds and receipts from the caches of
`self_authorization.py` and `approval_attribution.py` (offline; a missing one raises or fails
validation); allowances from public endpoints, cached in `data/state/<chain>.jsonl`.
Outputs: `results/defence_baselines_<chain>[_arbiscan]_w<from>-<to>[_PILOT].json`, with
`_VALIDATION_FAILED` appended when a check fails.
Checks: pair and record classes equal those of the attribution artefact of the same window
(required for the run of record); every record has a value; every state point is answered;
the state audit checked at least one answer; the arms are nested as their definitions require.
Failure modes (all loud): audit contradiction (RuntimeError); missing account kind (KeyError);
no completed chunk (FileNotFoundError); an unknown chain for state lookups (KeyError).
Complexity: three passes over the window's logs; two calls per record of the pairs without a
positive registry record, plus the sample.
Limitations: block-level state, so another transaction of the same block that changes the same
allowance is not separated (records that share token, owner, spender and block with a record of
another transaction are counted as "ambiguous_block"); an allowance spent without an event (some
token code does that) is not seen; account kinds are the node's state at lookup time; the state of
a counterfeit token is whatever its code returns, which is the point of the comparison.
Dependencies: numpy, pyarrow, scipy; `self_authorization.py`, `approval_attribution.py`,
`account_status.py`, `src.token_meta` (batch RPC).
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import math
import random
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import self_authorization as sa  # noqa: E402

ep, dr = sa.ep, sa.dr
REPO = sa.REPO
ALLOWANCE_SELECTOR, TOTAL_SUPPLY_SELECTOR = "0xdd62ed3e", "0x18160ddd"
EMPTY, REVERT = "empty", "revert"
CHANGED, UNCHANGED, CONSISTENT, INCONSISTENT, NO_ANSWER = (
    "changed", "unchanged", "consistent", "inconsistent", "no_answer")
FILTERS = ("strict", "no_zero_records", "state_change", "state_consistent")
REFERENCES = ("owner_caused", "no_forged")
STATE_PASSES, STATE_RETRIES, PACE_SECONDS, AUDIT_PACE_SECONDS = 3, 2, 0.25, 1.0
PASS_PAUSE_SECONDS = 20.0
STATE_AUDIT_SAMPLE, A_SAMPLE, SAMPLE_SEED = 200, 2000, 20261119
WORD_HEXLEN = 66


@dataclass(frozen=True)
class StateEndpoint:
    """A public endpoint for historical `eth_call`: calls per request, first block it serves, and
    the number of passes over the points still missing that it gets before the next endpoint is
    asked, and the seconds between its requests (None: the caller's pace)."""
    url: str
    batch: int
    from_block: int = 0
    passes: int = STATE_PASSES
    pace: float | None = None


def flat_endpoints(endpoints) -> list[StateEndpoint]:
    """The endpoints in order, with the members of every group (a tuple) in place."""
    return [m for e in endpoints for m in (e if isinstance(e, tuple) else (e,))]


# Measured on 2026-11-19 (`forged_edges_runs/arbitrum-one/e11_probe/`): blastapi answers
# historical eth_call from the first block (pre-Nitro state included) in batches of 100;
# tenderly from the Nitro genesis (22,207,818), in small requests (5 calls accepted) with a rate
# limit (14 of 20 requests of 3 calls accepted at 0.5 s apart, 20 of 20 single calls at 0.3 s),
# so it is the audit endpoint and is asked one point (plus the two canaries) per second;
# zan, publicnode, drpc and 1rpc refuse historical calls, arb1.arbitrum.io holds no history.
# blastapi fails part of its requests transiently (a first pass left 23% of the points), so it
# gets eight passes; tenderly then gets two over what is left.
STATE_ENDPOINTS = {
    "arbitrum-one": (StateEndpoint("https://arbitrum-one.public.blastapi.io", 100, 0, 8),
                     StateEndpoint("https://arbitrum.gateway.tenderly.co", 1, 22_207_818, 2)),
    # Measured on 2026-11-19 and 2026-11-22 (`forged_edges_runs/optimism/e11_probe/`):
    # mainnet.optimism.io answers historical eth_call before and after Bedrock and returned the
    # same WETH and USDC.e supplies as thirdweb at four pre-Bedrock blocks; it took 30 of 30
    # requests of 8 points (plus the two canaries) at 0.25 s apart and refuses 10 points (413).
    # Over longer stretches it answers about 30 requests a minute and refuses the rest with
    # -32016 ("requests per second capacity"): 158 of 191 complete at 1 s apart over 5 minutes,
    # and no more at 0.5 s. The first run of record on Optimism asked it at 0.25 s apart and was
    # refused most of the time, so it is now asked every 2 s.
    # thirdweb also answers before Bedrock but rate-limits (10 of 15 requests of 18 points at
    # 1 s apart); over 5 minutes it answered 61 of 61 requests of 18 points at 4 s apart and no
    # more at 3 s (61 of 70); later the same morning it refused most requests (-32005).
    # tenderly answers from the Bedrock block 105,235,063 only: 101 of 101 requests of 3 points
    # at 1.5 s apart over 3 minutes, every answer equal to the cached one (303). drpc returns WETH
    # totalSupply 0 at pre-Bedrock blocks where the others return positive values, so it is
    # asked from the Bedrock block only: one point a request (two refused), about 30 requests a
    # minute (153 of 163 at 1 s apart over 5 minutes), 57 of 57 answers equal to the cached ones.
    # All four are one group: mainnet.optimism.io and thirdweb take the points of a pass from
    # the lowest block up, tenderly and drpc from the highest block down, each at its own pace.
    # publicnode, zan and blastapi refuse historical calls.
    "optimism": ((StateEndpoint("https://mainnet.optimism.io", 8, 0, 8, 2.0),
                  StateEndpoint("https://10.rpc.thirdweb.com", 18, 0, 8, 4.0),
                  StateEndpoint("https://optimism.gateway.tenderly.co", 3, 105_235_063, 8, 1.5),
                  StateEndpoint("https://optimism.drpc.org", 1, 105_235_063, 8, 1.5)),),
}
# (token, first block at which its totalSupply is positive), measured 2026-11-19 (Arbitrum WETH:
# block 56) and 2026-11-22 (Optimism WETH predeploy: positive at block 0 on thirdweb and on
# mainnet.optimism.io).
CANARY = {"arbitrum-one": ("0x82af49447d8a07e3bd95bd0d56f35241523fbab1", 56),
          "optimism": ("0x4200000000000000000000000000000000000006", 0)}
READINGS = {
    "rule": "as self_authorization.py: moves, barely or small on the shares of kept pairs, "
            "clustered addresses and entities that differ",
    "against_the_rule": {"barely": "matches the rule", "small": "comes close to the rule",
                         "moves": "differs from the rule"},
    "admits_forged_pairs": "keeps at least one forged candidate pair",
    "fixed": "2026-11-19, after the attribution of record was read, before any state lookup",
}


# ================================================================================================
# Evidence from state
# ================================================================================================
def change_verdict(before: str | None, after: str | None) -> str:
    """changed / unchanged when both answers are 32-byte words, no_answer otherwise."""
    if not (is_word(before) and is_word(after)):
        return NO_ANSWER
    return CHANGED if int(before, 16) != int(after, 16) else UNCHANGED


def consistency_verdict(after: str | None, value: int) -> str:
    """consistent / inconsistent when the answer after the block is a word, no_answer otherwise."""
    if not is_word(after):
        return NO_ANSWER
    return CONSISTENT if int(after, 16) == value else INCONSISTENT


def is_word(x) -> bool:
    return isinstance(x, str) and len(x) == WORD_HEXLEN and x.startswith("0x")


def parse_answer(item: dict) -> str | None:
    """What one JSON-RPC answer says: a word (lower case), EMPTY, REVERT, or None (ask again)."""
    if not isinstance(item, dict):
        return None
    if "result" in item and isinstance(item["result"], str):
        r = item["result"].lower()
        if r in ("0x", ""):
            return EMPTY
        if len(r) == WORD_HEXLEN and r.startswith("0x"):
            try:
                int(r, 16)
            except ValueError:
                return None
            return r
        return EMPTY if r.startswith("0x") else None        # data of another length: no word
    err = item.get("error")
    if isinstance(err, dict) and "revert" in str(err.get("message", "")).lower():
        return REVERT
    return None


def allowance_data(owner: str, spender: str) -> str:
    return ALLOWANCE_SELECTOR + owner[2:].rjust(64, "0") + spender[2:].rjust(64, "0")


# ================================================================================================
# State lookups
# ================================================================================================
def ask_states(points: list[tuple], url: str, call, canary: tuple[str, int]) -> dict[tuple, str]:
    """One request: {point: answer} for the points answered, or {} when a canary fails.
    A point is (token, owner, spender, block)."""
    if not points:
        return {}
    token, first = canary
    lo, hi = max(first, min(p[3] for p in points)), max(first, max(p[3] for p in points))
    calls = [{"jsonrpc": "2.0", "id": j, "method": "eth_call",
              "params": [{"to": p[0], "data": allowance_data(p[1], p[2])}, hex(p[3])]}
             for j, p in enumerate(points)]
    calls += [{"jsonrpc": "2.0", "id": f"c{k}", "method": "eth_call",
               "params": [{"to": token, "data": TOTAL_SUPPLY_SELECTOR}, hex(b)]}
              for k, b in enumerate((lo, hi))]
    by_id = {r.get("id"): r for r in (call(calls, url) or []) if isinstance(r, dict)}
    for k in ("c0", "c1"):
        a = parse_answer(by_id.get(k))
        if not is_word(a) or int(a, 16) == 0:
            return {}
    out = {}
    for j, p in enumerate(points):
        a = parse_answer(by_id.get(j))
        if a is not None:
            out[p] = a
    return out


def state_call(calls: list[dict], url: str) -> list:
    from src.token_meta import _rpc_batch
    return _rpc_batch(calls, url, retries=STATE_RETRIES)


def load_state_cache(path: Path) -> dict[tuple, dict]:
    out = {}
    if path.exists():
        with path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    t, o, s, b = item["p"]
                    out[(t, o, s, int(b))] = {"v": item["v"], "e": item["e"]}
    return out


def fetch_states(points: list[tuple], endpoints, call, canary: tuple[str, int],
                 cache_path: Path | None = None, offline: bool = False,
                 passes: int | None = None, pace: float = PACE_SECONDS, log=print
                 ) -> tuple[dict[tuple, dict], dict]:
    """Answers for the state points, from the cache and then from the endpoints, each with its own
    batch size, first block and pace. The entries of `endpoints` are tried in order, and each gets
    all its passes over the points still missing (`StateEndpoint.passes`; `passes` overrides it for
    every endpoint), PASS_PAUSE_SECONDS apart, before the next one is asked, so that a slow
    endpoint is asked only for what the endpoints before it could not answer. An entry may be a
    group (a tuple of endpoints): its members are asked at the same time, one thread and one
    connection each, and take the points of a pass in turns, so that rate-limited endpoints add
    their rates. The points of a pass are sorted by block; members whose first block is the
    group's lowest take them from the bottom up, the others from the top down and only points at
    or above their own first block, until the two ends meet. A group gets as many passes as its
    member with the most, and a member stops after its own. Every later pass uses half the batch of the pass
    before (at least one point), so that a point whose canary block an endpoint cannot serve stops
    blocking the points asked with it. `pace` 0 turns every wait off (tests).
    Returns ({point: {"v": answer, "e": endpoint}}, counts)."""
    cache = load_state_cache(cache_path) if cache_path else {}
    have = {p: cache[p] for p in points if p in cache}
    stats = {"points": len(points), "from_cache": len(have), "fetched": 0, "requests": 0,
             "requests_answering_nothing": 0, "by_endpoint": Counter()}
    if not offline:
        sink = None
        if cache_path:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            sink = cache_path.open("a", encoding="utf-8")
        lock = threading.Lock()

        def take(e: StateEndpoint, size: int, todo: list[tuple], blocks: list[int],
                 cursor: list[int], from_top: bool) -> list[tuple]:
            """The next points of `e` (caller holds the lock); cursor = [low end, high end)."""
            lo, hi = cursor
            if not from_top:
                part = todo[lo:min(lo + size, hi)]
                cursor[0] = lo + len(part)
                return part
            start = max(lo, hi - size, bisect.bisect_left(blocks, e.from_block))
            part = todo[start:hi]
            cursor[1] = start if part else hi
            return part

        def ask_pass(e: StateEndpoint, k: int, todo: list[tuple], cursor: list[int],
                     from_top: bool = False) -> None:
            size = max(1, e.batch >> k)          # halved on every later pass
            wait = (e.pace if e.pace is not None else pace) if pace else 0.0
            blocks = [p[3] for p in todo]
            while True:
                with lock:
                    part = take(e, size, todo, blocks, cursor, from_top)
                if not part:
                    return
                got = ask_states(part, e.url, call, canary)
                with lock:
                    stats["requests"] += 1
                    if not got:
                        stats["requests_answering_nothing"] += 1  # failed, or a canary refused
                    for p, v in got.items():
                        have[p] = {"v": v, "e": e.url}
                        stats["fetched"] += 1
                        stats["by_endpoint"][e.url] += 1
                        if sink:
                            sink.write(json.dumps({"p": list(p), "v": v, "e": e.url},
                                                  separators=(",", ":")) + "\n")
                if wait:
                    time.sleep(wait)

        try:
            for entry in endpoints:
                group = entry if isinstance(entry, tuple) else (entry,)
                first = min(m.from_block for m in group)
                n_passes = max(m.passes for m in group) if passes is None else passes
                for k in range(n_passes):
                    todo = sorted((p for p in points if p not in have and p[3] >= first),
                                  key=lambda p: p[3])
                    if not todo:
                        break
                    if k and pace:
                        time.sleep(PASS_PAUSE_SECONDS)
                    active = [m for m in group if passes is not None or k < m.passes]
                    cursor = [0, len(todo)]
                    if len(active) == 1 and active[0].from_block == first:
                        ask_pass(active[0], k, todo, cursor)
                    else:
                        errors = []

                        def run_member(m):
                            try:
                                ask_pass(m, k, todo, cursor, m.from_block > first)
                            except BaseException as exc:  # surfaced below, never swallowed
                                errors.append(exc)
                        threads = [threading.Thread(target=run_member, args=(m,), daemon=True)
                                   for m in active]
                        for t in threads:
                            t.start()
                        for t in threads:
                            t.join()
                        if errors:
                            raise errors[0]
                    log(f"states: {len(have):,} of {len(points):,} after "
                        f"{' + '.join(m.url for m in active)}, pass {k + 1}")
                    if sink:
                        sink.flush()
        finally:
            if sink:
                with lock:              # a member thread may still be writing after an interrupt
                    sink.close()
    stats["missing"] = len(points) - len(have)
    stats["by_endpoint"] = dict(stats["by_endpoint"])
    return have, stats


def audit_states(have: dict[tuple, dict], endpoints, call, canary: tuple[str, int],
                 sample: int = STATE_AUDIT_SAMPLE, seed: int = SAMPLE_SEED,
                 pace: float = AUDIT_PACE_SECONDS) -> dict:
    """Ask a fixed sample of the answers again from another endpoint that serves its block, and
    raise RuntimeError on a difference. Unanswered sample points are counted as not checked."""
    keys = sorted(have)
    picked = random.Random(seed).sample(keys, min(sample, len(keys)))
    checked, eligible = 0, 0
    for p in picked:
        others = [e for e in flat_endpoints(endpoints)
                  if e.url != have[p]["e"] and p[3] >= e.from_block]
        if not others:
            continue
        eligible += 1
        for e in others:
            got = ask_states([p], e.url, call, canary)
            if pace:
                time.sleep(max(pace, e.pace or 0.0))
            if p in got:
                if got[p] != have[p]["v"]:
                    raise RuntimeError(f"state audit: {p} is {have[p]['v']} at {have[p]['e']} and "
                                       f"{got[p]} at {e.url}; nothing is written")
                checked += 1
                break
    return {"sampled": len(picked), "with_another_endpoint": eligible, "checked": checked,
            "not_checked": eligible - checked, "contradicted": 0}


# ================================================================================================
# Records
# ================================================================================================
def collect_values(jobs: list, wanted: set[tuple[str, int]]) -> dict[tuple[str, int], int]:
    """Values of the Approval records (tx hash lower case, log index) in `wanted`, from the logs."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    out: dict[tuple[str, int], int] = {}
    if not wanted:
        return out
    txs = pa.array(sorted({t for t, _ in wanted}))
    for lp, _, _ in jobs:
        t = pq.read_table(lp, columns=["transaction_hash", "log_index", "data"])
        tx = pc.utf8_lower(t["transaction_hash"])
        hit = pc.is_in(tx, value_set=txs)
        if not pc.any(hit).as_py():
            continue
        sub = t.filter(hit)
        for h, li, d in zip(pc.utf8_lower(sub["transaction_hash"]).to_pylist(),
                            sub["log_index"].to_pylist(), sub["data"].to_pylist()):
            k = (h, int(li))
            if k in wanted and isinstance(d, str) and len(d) == WORD_HEXLEN:
                out[k] = int(d, 16)
    return out


def state_points(rows: list[dict]) -> list[tuple]:
    """The two state points of every record: (token, owner, spender, block - 1) and (..., block)."""
    pts = set()
    for r in rows:
        if r["block"] >= 1:
            pts.add((r["token"], r["owner"], r["spender"], r["block"] - 1))
        pts.add((r["token"], r["owner"], r["spender"], r["block"]))
    return sorted(pts, key=lambda p: (p[3], p[0], p[1], p[2]))


def judge_rows(rows: list[dict], states: dict[tuple, dict]) -> dict:
    """Set `change` and `consistency` on every row (needs `value`); count the ambiguous blocks."""
    txs: dict[tuple, set] = {}
    for r in rows:
        txs.setdefault((r["token"], r["owner"], r["spender"], r["block"]), set()).add(r["tx"])
    ambiguous = 0
    for r in rows:
        k = (r["token"], r["owner"], r["spender"], r["block"])
        before = states.get((k[0], k[1], k[2], k[3] - 1), {}).get("v") if k[3] >= 1 else None
        after = states.get(k, {}).get("v")
        r["change"] = change_verdict(before, after)
        r["consistency"] = consistency_verdict(after, r["value"])
        r["ambiguous_block"] = len(txs[k]) > 1
        ambiguous += r["ambiguous_block"]
    return {"rows": len(rows), "ambiguous_block": ambiguous,
            "change": dict(Counter(r["change"] for r in rows)),
            "consistency": dict(Counter(r["consistency"] for r in rows))}


def wilson(k: int, n: int, z: float = 1.959964) -> list[float] | None:
    """Wilson score interval for k of n (95 % by default); None for n = 0."""
    if n == 0:
        return None
    p, d = k / n, 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


# ================================================================================================
# Run
# ================================================================================================
def survivors(m: int, has_a: np.ndarray, need_idx: np.ndarray, rows: list[dict]) -> dict:
    """Candidate-pair masks of the four filters. A pair with a positive registry record survives
    each; another pair survives a filter if one of its records does."""
    out = {"strict": has_a.copy()}
    tests = {"no_zero_records": lambda r: not r["zero"],
             "state_change": lambda r: r["change"] == CHANGED,
             "state_consistent": lambda r: r["consistency"] == CONSISTENT}
    for name, ok in tests.items():
        mask = has_a.copy()
        for r in rows:
            if ok(r):
                mask[need_idx[r["pair"]]] = True
        out[name] = mask
    return out


def classes_of(mask: np.ndarray, codes: np.ndarray) -> dict:
    return {c: int((mask & (codes == aa.PAIR_CODE[c])).sum()) for c in aa.PAIR_CLASSES}


def run(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts_fn, states_fn,
        labels: str = "dune", workers: int = ep.DEFAULT_WORKERS, limit_chunks: int | None = None,
        min_coverage: float = sa.DEFAULT_MIN_COVERAGE, sample: int = A_SAMPLE,
        seed: int = SAMPLE_SEED, log=print) -> dict:
    """Candidates and pair classes as `approval_attribution.run`, then the four filters, their
    arms and comparisons. `states_fn(points) -> ({point: {"v", "e"}}, stats incl. "audit")`.
    Nothing is written by this function."""
    t0 = time.time()
    exch, label_prov = dr.load_exchange_addresses(chain, labels, dr.LABELS_DIR)
    win, jobs, scan = sa.scan_window(chain, chain_dir, results_dir, workers, limit_chunks)
    cand = sa.candidates(chain, scan["keys"], scan["masks"], status_fn, exch, min_coverage)
    keys, masks, o_ids, s_ids, n_nodes = (cand["keys"], cand["masks"], cand["o_ids"],
                                          cand["s_ids"], cand["n_nodes"])
    m = len(keys)
    has_a = (masks & ep.A) != 0
    need_idx = np.flatnonzero(~has_a)
    log(f"{chain}: {m:,} candidate pairs, {len(need_idx):,} without a positive registry record")

    sa._init(*ep.load_token_sets(chain, results_dir))
    rows = aa.collect_rows(jobs, keys[need_idx])
    lookups = sorted({r["tx"] for r in rows if not (r["registry"] and not r["zero"])})
    receipts, receipt_stats = receipts_fn(lookups)
    row_stats = aa.classify_rows(rows, receipts)
    by_pair: dict[int, set] = {}
    for r in rows:
        by_pair.setdefault(r["pair"], set()).add(r["class"])
    codes = np.full(m, aa.PAIR_CODE[aa.OWNER_CAUSED], dtype=np.uint8)
    for j, i in enumerate(need_idx.tolist()):
        codes[i] = aa.PAIR_CODE[aa.pair_class(by_pair[j])] if j in by_pair else aa.PAIR_CODE[aa.UNRESOLVED]

    # --- the sample of pairs with a positive registry record ---------------------------------
    a_idx = np.flatnonzero(has_a)
    picked = np.array(sorted(random.Random(seed).sample(range(len(a_idx)), min(sample, len(a_idx)))),
                      dtype=np.int64)
    a_rows_all = aa.collect_rows(jobs, keys[a_idx[picked]]) if len(picked) else []
    first_a: dict[int, dict] = {}
    for r in sorted(a_rows_all, key=lambda r: (r["block"], r["log_index"])):
        if r["registry"] and not r["zero"] and r["pair"] not in first_a:
            first_a[r["pair"]] = r
    a_rows = list(first_a.values())

    values = collect_values(jobs, {(r["tx"], r["log_index"]) for r in rows + a_rows})
    for r in rows + a_rows:
        r["value"] = values.get((r["tx"], r["log_index"]))
    without_value = sum(1 for r in rows + a_rows if r["value"] is None)
    for r in rows + a_rows:
        if r["value"] is None:
            r["value"] = -1                            # matches no allowance; fails validation

    points = state_points(rows + a_rows)
    states, state_stats = states_fn(points)
    judged = judge_rows(rows, states)
    judged_a = judge_rows(a_rows, states)

    # --- arms ---------------------------------------------------------------------------------
    forged, owner_caused = codes == aa.PAIR_CODE[aa.FORGED], codes == aa.PAIR_CODE[aa.OWNER_CAUSED]
    keep = {"raw": np.ones(m, dtype=bool), "owner_caused": owner_caused, "no_forged": ~forged}
    keep.update(survivors(m, has_a, need_idx, rows))
    arms = {name: sa.heuristic(o_ids[k], s_ids[k], n_nodes) for name, k in keep.items()}
    pid = o_ids.astype(np.int64) * n_nodes + s_ids

    def kept_set(name):
        a = arms[name]
        return set((a["ko"] * np.int64(n_nodes) + a["ks"]).tolist())
    raw_kept = kept_set("raw")
    forged_pids = set(pid[forged].tolist())
    oc_in_raw = raw_kept & set(pid[owner_caused].tolist())

    comparisons, filters = {}, {}
    for f in FILTERS:
        comparisons[f] = {ref: sa.compare(arms[f], arms[ref], n_nodes) for ref in REFERENCES + ("raw",)}
        ks = kept_set(f)
        filters[f] = {
            "candidate_pairs_kept_by_class": classes_of(keep[f], codes),
            "forged_pairs_kept": int((keep[f] & forged).sum()),
            "forged_pairs_in_its_output": len(ks & forged_pids),
            "owner_caused_pairs_removed": int((~keep[f] & owner_caused).sum()),
            "owner_caused_pairs_of_the_raw_output_missing_from_its_output": len(oc_in_raw - ks),
            "admits_forged_pairs": bool((keep[f] & forged).any()),
            "against_the_rule": READINGS["against_the_rule"].get(
                comparisons[f]["owner_caused"]["reading"], comparisons[f]["owner_caused"]["reading"]),
        }

    def by_class(rs, field):
        out: dict[str, dict] = {}
        for r in rs:
            out.setdefault(r["class"], Counter())[r[field]] += 1
        return {k: dict(v) for k, v in out.items()}
    unchanged_a = sum(1 for r in a_rows if r["change"] == UNCHANGED)
    inconsistent_a = sum(1 for r in a_rows if r["consistency"] == INCONSISTENT)
    answered_a = sum(1 for r in a_rows if r["change"] != NO_ANSWER)
    return {
        "chain": chain,
        "question": "do simpler filters than the attribution rule keep the pairs the owner caused "
                    "and remove the forged ones",
        "readings": READINGS, "degree_limit": sa.DEGREE_CAP,
        "window": {"blocks": win["window"], "chunks_used": win["chunks_used"],
                   "chunks_completed_on_disk": win["chunks_completed_on_disk"],
                   "corpus_complete": win["corpus_complete"], "limited_to_chunks": limit_chunks},
        "labels": label_prov,
        "candidates": {"pairs": int(m), "addresses": n_nodes,
                       "with_a_positive_registry_record": int(has_a.sum()),
                       "without": int(len(need_idx))},
        "pairs": {c: int((codes == aa.PAIR_CODE[c]).sum()) for c in aa.PAIR_CLASSES},
        "records": {**row_stats, "without_a_value": without_value},
        "receipts": receipt_stats,
        "states": state_stats,
        "record_verdicts": judged,
        "record_verdicts_by_class": {"change": by_class(rows, "change"),
                                     "consistency": by_class(rows, "consistency")},
        "sample_of_positive_registry_records": {
            "pairs_sampled": int(len(picked)), "records": len(a_rows), "seed": seed,
            "verdicts": judged_a, "answered": answered_a,
            "unchanged": unchanged_a, "unchanged_share_interval_95": wilson(unchanged_a, answered_a),
            "inconsistent": inconsistent_a,
            "inconsistent_share_interval_95": wilson(inconsistent_a, answered_a),
            "note": "reported only; every pair with a positive registry record survives every filter",
        },
        "arms": {name: a["summary"] for name, a in arms.items()},
        "comparisons": comparisons,
        "filters": filters,
        "seconds": round(time.time() - t0, 1),
    }


def validate(result: dict, aa_artefact: dict | None, of_record: bool) -> dict:
    """Agreement with the attribution artefact of the same window, completeness of the lookups,
    and the nesting that the definitions of the arms imply."""
    arms, st, rec = result["arms"], result["states"], result["records"]
    n = {a: arms[a]["pairs_between_active_eoas"] for a in arms}
    checks = {
        "every_record_has_a_value": rec["without_a_value"] == 0,
        "every_state_point_answered": st["missing"] == 0,
        "state_audit_checked_something": st["points"] == 0 or st["audit"].get("checked", 0) > 0
        or (st["audit"].get("note") == "offline" and not of_record),
        "strict_within_the_rule": n["strict"] <= n["owner_caused"],
        "filters_keep_the_strict_pairs": all(n[f] >= n["strict"] for f in FILTERS),
        "pairs_kept_within_candidates": all(arms[a]["pairs_kept"] + arms[a]["pairs_dropped_by_limit"]
                                            == n[a] for a in arms),
        "pair_classes_add_up": sum(result["pairs"].values()) == result["candidates"]["pairs"],
    }
    if aa_artefact is None:
        checks["same_classes_as_the_attribution"] = not of_record
        agreement = "no attribution artefact for this window on disk"
    else:
        checks["same_classes_as_the_attribution"] = bool(
            aa_artefact["window"]["blocks"] == result["window"]["blocks"]
            and aa_artefact["pairs"] == result["pairs"]
            and aa_artefact["records"]["by_class"] == result["records"]["by_class"]
            and aa_artefact["arms"]["owner_caused"] == arms["owner_caused"]
            and aa_artefact["arms"]["no_forged"] == arms["no_forged"])
        agreement = "compared with the attribution artefact of the same window"
    return {"ok": all(checks.values()), "checks": checks, "attribution": agreement}


def manifest(chain_dir: Path) -> dict:
    base = aa.manifest(chain_dir)
    base["scripts_sha256"]["defence_baselines.py"] = hashlib.sha256(
        Path(__file__).read_bytes()).hexdigest()
    return base


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--cache-dir", default=str(HERE.parent / "data"))
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None,
                    help="use only the newest N completed chunks (always a pilot)")
    ap.add_argument("--min-coverage", type=float, default=sa.DEFAULT_MIN_COVERAGE)
    ap.add_argument("--of-record", action="store_true")
    ap.add_argument("--offline-states", action="store_true", help="allowances from the cache only")
    a = ap.parse_args(argv)
    if a.of_record and a.limit_chunks:
        ap.error("--of-record and --limit-chunks exclude each other")
    chain_dir = Path(a.approvals_dir) / a.chain
    endpoints, canary = STATE_ENDPOINTS[a.chain], CANARY[a.chain]
    receipt_cache = Path(a.cache_dir) / "receipts" / f"{a.chain}.jsonl"
    state_cache = Path(a.cache_dir) / "state" / f"{a.chain}.jsonl"

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    def receipts_fn(hashes):
        have, stats = aa.fetch_receipts(hashes, [], aa.receipt_call, receipt_cache, offline=True)
        return have, stats

    def states_fn(points):
        have, stats = fetch_states(points, endpoints, state_call, canary, state_cache,
                                   a.offline_states)
        stats["audit"] = ({"checked": 0, "note": "offline"} if a.offline_states
                          else audit_states(have, endpoints, state_call, canary))
        stats["endpoints"] = [e.url for e in flat_endpoints(endpoints)]
        return have, stats

    result = run(a.chain, chain_dir, Path(a.results_dir), status_fn, receipts_fn, states_fn,
                 a.labels, a.workers, a.limit_chunks, a.min_coverage)
    result["run_status"] = "of record" if a.of_record else "pilot"
    out_dir = Path(a.out_dir)
    aa_path = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"],
                                         not a.of_record, True)
    aa_artefact = json.loads(aa_path.read_text()) if aa_path.exists() else None
    result["validation"] = validate(result, aa_artefact, a.of_record)
    result["manifest"] = manifest(chain_dir)
    out = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], not a.of_record,
                                     result["validation"]["ok"], stem="defence_baselines")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    f = result["filters"]
    print(f"{a.chain} [{result['run_status']}] window {result['window']['blocks']}: validation "
          f"{'ok' if result['validation']['ok'] else 'FAILED'}; " + "; ".join(
              f"{k}: {v['against_the_rule']}, forged kept {v['forged_pairs_kept']}, owner-caused "
              f"removed {v['owner_caused_pairs_removed']}" for k, v in f.items()) + f" -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
