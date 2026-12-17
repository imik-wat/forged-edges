#!/usr/bin/env python3
"""The undecided pairs of the attribution and the loss of the restricted heuristic (E8).

Design, readings and decisions: `docs/EXPERIMENT_UNDECIDED.md`, fixed on
2026-11-23 (decisions A1 to A4), committed in `1725529` and timestamped with OpenTimestamps
(`docs/EXPERIMENT_UNDECIDED.md.ots`) before any lookup. The SHA-256 of that file is
DESIGN_SHA256 below; a run whose design file differs fails validation. This header restates the
design; where the two differ, the design file is binding.

Question
--------
`approval_attribution.py` leaves candidate pairs "unresolved" when no record shows who caused it:
almost all of them rest on records of tokens outside the registry, which emit what their code
decides. The restricted heuristic (its `owner_caused` arm) drops them. E8 measures what that
costs and decides some of them with evidence that does not depend on any token's code.

Evidence added to the kinds of `approval_attribution.py`
--------------------------------------------------------
R1 owner_signed  the record's transaction input contains, at any byte offset, an EIP-2612 permit
                 (owner, spender, value, deadline, v, r, s) or a DAI-style permit (holder,
                 spender, nonce, expiry, allowed, v, r, s) naming the record's owner and spender,
                 whose signature recovers to the owner. Digest: EIP-712 with the domain separator
                 that the record's token returns (`DOMAIN_SEPARATOR()` at block b-1); nonce
                 `nonces(owner)` at b-1 or one of the next three (EIP-2612), the nonce in the
                 struct (DAI-style). Asked of every record of every unresolved pair.
R3 owner_code    the record's transaction was sent to the owner's address and not by the owner:
                 the owner's address executed code, which for an account without contract code
                 means an EIP-7702 delegation set by the owner's key. What the delegated code does
                 is attributed to the owner (assumption, decision A1). Asked of every record of
                 every unresolved and every forged pair.
F1               a forged pair with a record that satisfies R3 is "contradicted" and becomes the
                 owner's in the E8 classes.
R2 listed_token  (sensitivity only, decision A2) tokens of the pinned Uniswap Labs Default list are
                 treated as registry tokens: positive value, allowance_spent and
                 stranger_zero_transfer apply to them. Needs no lookup.

Classes and arms (limit of ten; the limits 5, 20 and 50 of E9 as a description)
------------------------------------------------------------------------------
old       the classes of the attribution artefact (checked equal to it)
primary   old + R1 + R3 + F1          (owner_caused', forged', unresolved')
r1_only   old + R1                     (A1: the pairs of R3 reported on their own)
listed    primary + R2                 (owner_caused'', forged'')
For each: no_forged = candidates without the forged pairs; owner_caused = the owner-caused pairs.

Readings (section 5 of the design)
----------------------------------
F1  "holds" if no record of a forged pair satisfies R3; "contradicted for N pairs" otherwise.
L0  no_forged against owner_caused under the old classes, read barely / small / moves by the rule
    of `self_authorization.py`.
L1  the same under the primary classes; the finding of E8: barely "loses at most a negligible
    part", small "loses at most a small part", moves "loses a material part". It is an upper
    bound on the loss: an unresolved pair is not shown to be the owner's.
R   counts of unresolved pairs made the owner's by R1, by R3, by either (candidates, raw output).
S   L1 under the listed classes, with the pairs R2 turns into owner_caused'' and forged''; always
    labelled with the number of listed tokens it trusts; never in place of L1.
D1  what stays undecided in the raw output under the primary classes.
D2  (Optimism, after Bedrock; decision A4) call traces of the transactions behind the records of
    unresolved and forged pairs in the raw output: the caller of the call that emitted each record,
    and whether the owner's address ran code; a description of what R3 misses.

Before the first lookup
-----------------------
On 2026-11-23 at about 11:35 UTC, after the design was committed and its readings fixed (11:20 UTC)
but before its timestamp was anchored, an offline dry run on the two newest Arbitrum chunks
(`--limit-chunks 2 --offline`, artefact in `forged_edges_runs/arbitrum-one/e8/dryrun/`) checked
that the code runs on real records. It sent no request and had no transaction body, so R1, R3, F1
and D2 were not computed; it did compute L0 and the R2 sensitivity on that window, which need no
lookup. It is not a result. The only change after it: receipts that a pilot window needs and the
cache lacks are fetched from the attribution's endpoints (the run of record needs none).

Lookups
-------
Transaction bodies (`eth_getTransactionByHash`), cached in `data/transactions/<chain>.jsonl`. A
body is accepted only with the hash asked for and the sender of the cached receipt. All endpoints
of a chain take batches from one queue at their own pace and batch size (measured 2026-11-23); a
fixed sample is asked again from another endpoint and a difference in from, to or input raises.
State calls for permit candidates (`DOMAIN_SEPARATOR()`, `nonces(owner)` at b-1) through the
endpoints and WETH canaries of `defence_baselines.py`, cached in `data/calls/<chain>.jsonl`.
Traces through drpc, cached in `data/traces/<chain>.jsonl`.

Checks (validation): design file unchanged; every needed body answered and none with another
sender; the body audit checked something; every state call answered; the old classes, record
kinds and arms equal the attribution artefact of the same window (required for the run of
record); the classes add up; owner_caused grows and forged shrinks from old to primary.
Failure modes (all loud): a body audit difference (RuntimeError); a missing account kind
(KeyError); no completed chunk (FileNotFoundError); a token list whose SHA-256 differs from the pin
(RuntimeError).
Complexity: two passes over the window's logs; one body per transaction of the records asked;
O(input bytes) search per record; a few state calls per permit candidate; one clustering per arm
and limit.
Limitations: only the two standard permit forms; calls into delegated code from other contracts
are not seen by R3 (D2 describes this on one chain); R2 trusts token code that is not audited;
L1 bounds the loss from above; account kinds are those at lookup time.
Dependencies: numpy, scipy; `self_authorization.py`, `approval_attribution.py`,
`defence_baselines.py` (endpoints, canaries, answer parsing), `account_status.py`. Keccak-256 and
secp256k1 recovery are implemented here in pure Python (decision A3); the re-derivation uses other
implementations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import defence_baselines as db  # noqa: E402
import self_authorization as sa  # noqa: E402

ep, dr = sa.ep, sa.dr
REPO = sa.REPO
DESIGN = HERE.parent / "docs" / "EXPERIMENT_UNDECIDED.md"
DESIGN_SHA256 = "435c5ed02223f1f73b42f496da1516dc416efa02153aa621c306f33366ef5589"
TOKEN_LIST = Path("/Volumes/Crucial X9/forged_edges_runs/e8/tokenlist/uniswap_default_tokenlist.json")
TOKEN_LIST_SHA256 = "77b736eeb32c3436bc6d0483fba568c9b898362aa4920f57d048fe0f79c395be"
CHAIN_ID = {"arbitrum-one": 42161, "optimism": 10}
LIMITS = (5, 10, 20, 50)
RECORD_LIMIT = sa.DEGREE_CAP
OWNER_SIGNED, OWNER_CODE = "owner_signed", "owner_code"
NONCE_WINDOW = 4
HOLDS = "holds"
L1_TEXT = {"barely": "loses at most a negligible part", "small": "loses at most a small part",
           "moves": "loses a material part"}


# ================================================================================================
# Keccak-256 (the Ethereum variant: padding 0x01 ... 0x80, rate 136 bytes)
# ================================================================================================
_MASK = (1 << 64) - 1
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14]]


def _rol(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _MASK if n else v


def _keccak_f(a: list) -> list:
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)]
             for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    """Keccak-256 of `data` (not FIPS SHA3-256). O(len(data))."""
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i:off + 8 * i + 8], "little")
        a = _keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()[:8]


# ================================================================================================
# secp256k1 public-key recovery
# ================================================================================================
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % _P == 0:
            return None
        lam = 3 * p[0] * p[0] * pow(2 * p[1], -1, _P) % _P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, _P) % _P
    x = (lam * lam - p[0] - q[0]) % _P
    return x, (lam * (p[0] - x) - p[1]) % _P


def _mul(k: int, p):
    r = None
    while k:
        if k & 1:
            r = _add(r, p)
        p = _add(p, p)
        k >>= 1
    return r


def address_of_point(q) -> str:
    return "0x" + keccak256(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[12:].hex()


def address_of_key(secret: int) -> str:
    """Address of a private key (used by the tests only)."""
    return address_of_point(_mul(secret % _N, _G))


def recover_address(msg_hash: bytes, v: int, r: int, s: int) -> str | None:
    """The address whose key signed `msg_hash` with (v, r, s), or None for a signature that does
    not name a point. v is 27/28 or 0/1. High s is accepted: it is the other form of a signature
    made with the same key, which is all the evidence needs."""
    if v in (27, 28):
        v -= 27
    if v not in (0, 1) or not 1 <= r < _N or not 1 <= s < _N or len(msg_hash) != 32:
        return None
    y2 = (pow(r, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if y * y % _P != y2:
        return None
    if y % 2 != v:
        y = _P - y
    e = int.from_bytes(msg_hash, "big") % _N
    rinv = pow(r, -1, _N)
    q = _add(_mul(s * rinv % _N, (r, y)), _mul((-e * rinv) % _N, _G))
    return None if q is None else address_of_point(q)


# ================================================================================================
# Permits
# ================================================================================================
EIP2612_SIGNATURE = "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"
DAI_SIGNATURE = "permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)"
EIP2612_TYPEHASH = keccak256(b"Permit(address owner,address spender,uint256 value,uint256 nonce,"
                             b"uint256 deadline)")
DAI_TYPEHASH = keccak256(b"Permit(address holder,address spender,uint256 nonce,uint256 expiry,"
                         b"bool allowed)")
DOMAIN_SEPARATOR_DATA = selector("DOMAIN_SEPARATOR()")
NONCES_SELECTOR = selector("nonces(address)")
V_VALUES = (0, 1, 27, 28)


def _addr_word(a: str) -> bytes:
    return bytes(12) + bytes.fromhex(a[2:])


def _u(x: int) -> bytes:
    return int(x).to_bytes(32, "big")


def nonces_data(owner: str) -> str:
    return NONCES_SELECTOR + _addr_word(owner).hex()


def find_permits(input_hex: str, owner: str, spender: str) -> list[dict]:
    """Every reading of the input as a permit of the two forms that names `owner` then `spender`
    as consecutive 32-byte words, at any byte offset. A reading is a candidate only: nothing is
    evidence before its signature recovers to the owner. O(len(input))."""
    try:
        data = bytes.fromhex(input_hex[2:] if input_hex.startswith("0x") else input_hex)
    except ValueError:
        return []
    key = _addr_word(owner) + _addr_word(spender)
    out, start = [], 0
    while True:
        i = data.find(key, start)
        if i < 0:
            return out
        start = i + 1
        words = []
        for k in range(6):
            lo = i + 64 + 32 * k
            if lo + 32 > len(data):
                break
            words.append(int.from_bytes(data[lo:lo + 32], "big"))
        before = "0x" + data[i - 4:i].hex() if i >= 4 else None
        if len(words) >= 5 and words[2] in V_VALUES:
            out.append({"form": "eip2612", "offset": i, "selector_before": before,
                        "value": words[0], "deadline": words[1], "v": words[2], "r": words[3],
                        "s": words[4]})
        if len(words) >= 6 and words[2] in (0, 1) and words[3] in V_VALUES:
            out.append({"form": "dai", "offset": i, "selector_before": before,
                        "nonce": words[0], "expiry": words[1], "allowed": words[2],
                        "v": words[3], "r": words[4], "s": words[5]})


def permit_digest(domain_separator: bytes, struct_hash: bytes) -> bytes:
    return keccak256(b"\x19\x01" + domain_separator + struct_hash)


def eip2612_struct(owner: str, spender: str, value: int, nonce: int, deadline: int) -> bytes:
    return keccak256(EIP2612_TYPEHASH + _addr_word(owner) + _addr_word(spender) + _u(value)
                     + _u(nonce) + _u(deadline))


def dai_struct(holder: str, spender: str, nonce: int, expiry: int, allowed: int) -> bytes:
    return keccak256(DAI_TYPEHASH + _addr_word(holder) + _addr_word(spender) + _u(nonce)
                     + _u(expiry) + _u(allowed))


def verify_permit(cand: dict, owner: str, spender: str, domain_separator: bytes | None,
                  nonce0: int | None) -> bool:
    """Does the candidate's signature recover to `owner`? EIP-2612 tries the nonces nonce0 to
    nonce0 + NONCE_WINDOW - 1; DAI-style uses the nonce in the struct."""
    if domain_separator is None or len(domain_separator) != 32:
        return False
    if cand["form"] == "dai":
        h = permit_digest(domain_separator, dai_struct(owner, spender, cand["nonce"],
                                                       cand["expiry"], cand["allowed"]))
        return recover_address(h, cand["v"], cand["r"], cand["s"]) == owner
    if nonce0 is None:
        return False
    for n in range(nonce0, nonce0 + NONCE_WINDOW):
        h = permit_digest(domain_separator, eip2612_struct(owner, spender, cand["value"], n,
                                                           cand["deadline"]))
        if recover_address(h, cand["v"], cand["r"], cand["s"]) == owner:
            return True
    return False


# ================================================================================================
# Lookups: one queue, several endpoints, each at its own batch size and pace
# ================================================================================================
@dataclass(frozen=True)
class Endpoint:
    url: str
    batch: int
    pace: float
    from_block: int = 0


# Measured 2026-11-23 on transactions of recent blocks (probe in forged_edges_runs/tools/):
# blastapi and tenderly (Arbitrum) answered batches of 10 (larger untested), mainnet.optimism.io
# 10 (20 gives 413), thirdweb 20 (50 gives 413), tenderly (Optimism) 20, drpc 3 (10 gives 400).
# Paces as in defence_baselines.py.
TX_ENDPOINTS = {
    "arbitrum-one": (Endpoint("https://arbitrum-one.public.blastapi.io", 10, 0.25),
                     Endpoint("https://arbitrum.gateway.tenderly.co", 10, 1.5)),
    "optimism": (Endpoint("https://mainnet.optimism.io", 10, 2.0),
                 Endpoint("https://10.rpc.thirdweb.com", 20, 4.0),
                 Endpoint("https://optimism.gateway.tenderly.co", 20, 1.5),
                 Endpoint("https://optimism.drpc.org", 3, 1.5)),
}
TRACE_ENDPOINTS = {"optimism": (Endpoint("https://optimism.drpc.org", 1, 1.5, 105_235_063),)}
TX_PASSES, CALL_PASSES, TRACE_PASSES = 6, 6, 3
QUIT_AFTER_EMPTY = 5                     # an endpoint stops for the pass after this many empty answers
TX_AUDIT_SAMPLE, AUDIT_SEED = 200, 20261123
TX_RETRIES = 2


def rpc_call(calls: list[dict], url: str) -> list:
    from src.token_meta import _rpc_batch
    return _rpc_batch(calls, url, retries=TX_RETRIES)


def queue_fetch(keys: list, endpoints, ask, passes: int, pace: bool = True, log=print,
                what: str = "items", eligible=lambda e, k: True, on_answer=None) -> tuple[dict, dict]:
    """Answers for `keys`. In each pass every endpoint runs in its own thread and takes batches
    from one shared queue; what a batch leaves unanswered may be taken by another endpoint in the
    same pass (never by the same one) and otherwise waits for the next pass. An endpoint
    stops for the pass after QUIT_AFTER_EMPTY consecutive empty answers. `ask(batch, endpoint) ->
    {key: answer}`; `eligible(endpoint, key)` limits which keys an endpoint may take;
    `on_answer(key, answer, url)` is called under the lock for each new answer (the cache write).
    Returns ({key: (answer, url)}, stats). An exception in a thread is raised here."""
    have: dict = {}
    stats = {"requests": 0, "requests_answering_nothing": 0, "by_endpoint": Counter()}
    lock = threading.Lock()
    for k in range(passes):
        todo = [x for x in keys if x not in have]
        if not todo:
            break
        queues = {e.url: deque(x for x in todo if eligible(e, x)) for e in endpoints}
        taken: set = set()
        errors: list = []

        def work(e):
            empty = 0
            try:
                while empty < QUIT_AFTER_EMPTY:
                    with lock:
                        part, q = [], queues[e.url]
                        while q and len(part) < e.batch:
                            x = q.popleft()
                            if x not in taken and x not in have:
                                taken.add(x)
                                part.append(x)
                    if not part:
                        return
                    got = ask(part, e)
                    with lock:
                        stats["requests"] += 1
                        for x, v in got.items():
                            if x in taken and x not in have:
                                have[x] = (v, e.url)
                                stats["by_endpoint"][e.url] += 1
                                if on_answer is not None:
                                    on_answer(x, v, e.url)
                        for x in part:                     # unanswered: free for the others
                            if x not in have:
                                taken.discard(x)
                        if not got:
                            stats["requests_answering_nothing"] += 1
                    empty = 0 if got else empty + 1
                    if pace and e.pace:
                        time.sleep(e.pace)
            except BaseException as exc:                     # noqa: BLE001 - re-raised below
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(e,), daemon=True) for e in endpoints]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if errors:
            raise errors[0]
        log(f"{what}: {len(have):,} of {len(keys):,} after pass {k + 1}")
    stats["by_endpoint"] = dict(stats["by_endpoint"])
    stats["missing"] = len(keys) - len(have)
    return have, stats


# --- transaction bodies -------------------------------------------------------------------------
def reduce_tx(t: dict) -> dict:
    to = t.get("to")
    return {"from": str(t["from"]).lower(), "to": to.lower() if isinstance(to, str) else None,
            "type": str(t.get("type", "0x0")).lower(), "input": str(t.get("input", "0x")).lower()}


def ask_transactions(hashes: list[str], e: Endpoint, call, expected_from: dict,
                     rejected: Counter) -> dict[str, dict]:
    """One batch: {hash: reduced body} for bodies with the hash asked for and, when known, the
    sender of the cached receipt (another sender is counted in `rejected` and not accepted)."""
    calls = [{"jsonrpc": "2.0", "id": j, "method": "eth_getTransactionByHash", "params": [h]}
             for j, h in enumerate(hashes)]
    out = {}
    for r in call(calls, e.url) or []:
        if not (isinstance(r, dict) and isinstance(r.get("result"), dict)):
            continue
        j, t = r.get("id"), r["result"]
        if not isinstance(j, int) or not 0 <= j < len(hashes):
            continue
        h = hashes[j]
        if str(t.get("hash", "")).lower() != h.lower():
            continue
        try:
            body = reduce_tx(t)
            bytes.fromhex(body["input"][2:])
        except (KeyError, ValueError, TypeError):
            continue
        if h in expected_from and body["from"] != expected_from[h]:
            rejected[e.url] += 1
            continue
        out[h] = body
    return out


class Sink:
    """Append-only JSON-lines cache, flushed after every line, so that a stopped run keeps every
    answer it received. No file is opened when `path` is None."""

    def __init__(self, path: Path | None):
        self.f = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.f = path.open("a", encoding="utf-8")

    def write(self, item: dict) -> None:
        if self.f is not None:
            self.f.write(json.dumps(item, separators=(",", ":")) + "\n")
            self.f.flush()

    def close(self) -> None:
        if self.f is not None:
            self.f.close()


def load_jsonl(path: Path | None, key) -> dict:
    out = {}
    if path is not None and path.exists():
        with path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    out[key(item)] = item
    return out


def fetch_transactions(hashes: list[str], endpoints, call, expected_from: dict,
                       cache_path: Path | None = None, offline: bool = False,
                       passes: int = TX_PASSES, pace: bool = True, log=print) -> tuple[dict, dict]:
    """Reduced bodies {hash: {"from", "to", "type", "input", "endpoint"}}, from the cache and then
    from the endpoints; new bodies are appended to the cache."""
    cache = load_jsonl(cache_path, lambda d: d["tx"])
    have = {h: cache[h] for h in hashes if h in cache}
    stats = {"transactions": len(hashes), "from_cache": len(have), "fetched": 0,
             "rejected_for_another_sender": {}}
    todo = [h for h in hashes if h not in have]
    if todo and not offline:
        rejected: Counter = Counter()
        sink = Sink(cache_path)
        try:
            got, qs = queue_fetch(todo, endpoints,
                                  lambda part, e: ask_transactions(part, e, call, expected_from,
                                                                   rejected),
                                  passes, pace, log, "transactions",
                                  on_answer=lambda h, body, url: sink.write(
                                      {"tx": h, "endpoint": url, **body}))
        finally:
            sink.close()
        for h, (body, url) in got.items():
            have[h] = {"tx": h, "endpoint": url, **body}
        stats.update({k: qs[k] for k in ("requests", "requests_answering_nothing", "by_endpoint")})
        stats["fetched"] = len(got)
        stats["rejected_for_another_sender"] = dict(rejected)
    stats["missing"] = len(hashes) - len(have)
    for h in have:
        if h in expected_from and have[h]["from"] != expected_from[h]:
            raise RuntimeError(f"cached body of {h} has another sender than its receipt")
    return have, stats


def audit_transactions(have: dict, endpoints, call, sample: int = TX_AUDIT_SAMPLE,
                       seed: int = AUDIT_SEED, pace: bool = True) -> dict:
    """Ask a fixed sample of the bodies again from another endpoint; raise on a difference in
    from, to or input. A body no other endpoint returns is counted as not checked."""
    keys = sorted(have)
    picked = random.Random(seed).sample(keys, min(sample, len(keys)))
    checked = 0
    for h in picked:
        for e in endpoints:
            if e.url == have[h]["endpoint"]:
                continue
            got = ask_transactions([h], e, call, {}, Counter())
            if pace and e.pace:
                time.sleep(e.pace)
            if h in got:
                if any(got[h][k] != have[h][k] for k in ("from", "to", "input")):
                    raise RuntimeError(f"transaction audit: {h} differs between "
                                       f"{have[h]['endpoint']} and {e.url}; nothing is written")
                checked += 1
                break
    return {"sampled": len(picked), "checked": checked, "not_checked": len(picked) - checked,
            "contradicted": 0}


# --- state calls (eth_call with the canaries of defence_baselines.py) ---------------------------
def ask_calls(points: list[tuple], e: Endpoint, call, canary: tuple[str, int]) -> dict:
    """One request of eth_call points (to, data, block) plus two canaries; {} if a canary fails.
    Answers are parsed as `defence_baselines.parse_answer` does (word, empty, revert)."""
    if not points:
        return {}
    token, first = canary
    lo, hi = max(first, min(p[2] for p in points)), max(first, max(p[2] for p in points))
    calls = [{"jsonrpc": "2.0", "id": j, "method": "eth_call",
              "params": [{"to": p[0], "data": p[1]}, hex(p[2])]} for j, p in enumerate(points)]
    calls += [{"jsonrpc": "2.0", "id": f"c{k}", "method": "eth_call",
               "params": [{"to": token, "data": db.TOTAL_SUPPLY_SELECTOR}, hex(b)]}
              for k, b in enumerate((lo, hi))]
    by_id = {r.get("id"): r for r in (call(calls, e.url) or []) if isinstance(r, dict)}
    for k in ("c0", "c1"):
        a = db.parse_answer(by_id.get(k))
        if not db.is_word(a) or int(a, 16) == 0:
            return {}
    out = {}
    for j, p in enumerate(points):
        a = db.parse_answer(by_id.get(j))
        if a is not None:
            out[p] = a
    return out


def fetch_calls(points: list[tuple], endpoints, call, canary, cache_path: Path | None = None,
                offline: bool = False, passes: int = CALL_PASSES, pace: bool = True,
                log=print) -> tuple[dict, dict]:
    cache = load_jsonl(cache_path, lambda d: (d["p"][0], d["p"][1], int(d["p"][2])))
    have = {p: cache[p]["v"] for p in points if p in cache}
    stats = {"points": len(points), "from_cache": len(have), "fetched": 0}
    todo = [p for p in points if p not in have]
    if todo and not offline:
        sink = Sink(cache_path)
        try:
            got, qs = queue_fetch(todo, endpoints, lambda part, e: ask_calls(part, e, call, canary),
                                  passes, pace, log, "state calls",
                                  eligible=lambda e, p: p[2] >= e.from_block,
                                  on_answer=lambda p, v, url: sink.write(
                                      {"p": list(p), "v": v, "e": url}))
        finally:
            sink.close()
        have.update({p: v for p, (v, _) in got.items()})
        stats["fetched"] = len(got)
        stats["by_endpoint"] = qs["by_endpoint"]
    stats["missing"] = len(points) - len(have)
    return have, stats


# --- traces -------------------------------------------------------------------------------------
def reduce_trace(frame: dict) -> dict:
    """From a callTracer result with logs: the Approval logs in execution order, each with the
    caller of the call that emitted it (the nearest enclosing frame, other than a delegatecall,
    whose target is the emitting contract), and the addresses whose code ran (targets of frames)."""
    approvals, code_ran = [], set()

    def walk(f: dict, chain: list):
        chain = chain + [f]
        if f.get("to"):
            code_ran.add(f["to"].lower())
        calls = f.get("calls") or []
        logs = sorted(f.get("logs") or [], key=lambda g: int(str(g.get("position", "0x0")), 0))
        li = 0
        for i in range(len(calls) + 1):
            while li < len(logs) and int(str(logs[li].get("position", "0x0")), 0) <= i:
                g = logs[li]
                li += 1
                topics = [t.lower() for t in g.get("topics") or []]
                if len(topics) == 3 and topics[0] == aa.APPROVAL_TOPIC0 and len(g.get("data", "")) == 66:
                    emitter = g["address"].lower()
                    caller = next((c.get("from", "").lower() for c in reversed(chain)
                                   if (c.get("to") or "").lower() == emitter
                                   and str(c.get("type", "")).upper() != "DELEGATECALL"), None)
                    approvals.append([emitter, "0x" + topics[1][-40:], "0x" + topics[2][-40:], caller])
            if i < len(calls):
                walk(calls[i], chain)
    walk(frame, [])
    return {"approvals": approvals, "code_ran": sorted(code_ran)}


def ask_trace(hashes: list[str], e: Endpoint, call) -> dict:
    out = {}
    for h in hashes:
        r = call([{"jsonrpc": "2.0", "id": 0, "method": "debug_traceTransaction",
                   "params": [h, {"tracer": "callTracer", "tracerConfig": {"withLog": True}}]}], e.url)
        item = next((x for x in (r or []) if isinstance(x, dict) and isinstance(x.get("result"), dict)), None)
        if item is not None:
            try:
                out[h] = reduce_trace(item["result"])
            except (KeyError, ValueError, TypeError, AttributeError):
                continue
    return out


def fetch_traces(blocks: dict[str, int], endpoints, call, cache_path: Path | None = None,
                 offline: bool = False, passes: int = TRACE_PASSES, pace: bool = True,
                 log=print) -> tuple[dict, dict]:
    """Reduced traces of the transactions {hash: block} whose block the endpoints serve
    (`from_block`); the others are counted and not asked."""
    first = min(e.from_block for e in endpoints)
    hashes = sorted(h for h, b in blocks.items() if b >= first)
    cache = load_jsonl(cache_path, lambda d: d["tx"])
    have = {h: cache[h] for h in hashes if h in cache}
    stats = {"transactions": len(blocks), "before_the_first_traced_block": len(blocks) - len(hashes),
             "first_traced_block": first, "from_cache": len(have), "fetched": 0}
    todo = [h for h in hashes if h not in have]
    if todo and not offline:
        sink = Sink(cache_path)
        try:
            got, _ = queue_fetch(todo, endpoints, lambda part, e: ask_trace(part, e, call), passes,
                                 pace, log, "traces",
                                 on_answer=lambda h, t, url: sink.write({"tx": h, "endpoint": url, **t}))
        finally:
            sink.close()
        have.update({h: {"tx": h, "endpoint": url, **t} for h, (t, url) in got.items()})
        stats["fetched"] = len(got)
    stats["missing"] = len(hashes) - len(have)
    return have, stats


# ================================================================================================
# Token list (R2)
# ================================================================================================
def listed_tokens(path: Path, chain: str, expect_sha256: str | None = TOKEN_LIST_SHA256) -> tuple:
    """Lower-case addresses of the pinned list for the chain, and its provenance."""
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expect_sha256 is not None and digest != expect_sha256:
        raise RuntimeError(f"token list {path} has SHA-256 {digest}, not the pinned {expect_sha256}")
    d = json.loads(raw)
    tokens = sorted({t["address"].lower() for t in d["tokens"] if t.get("chainId") == CHAIN_ID[chain]})
    v = d.get("version", {})
    return tokens, {"name": d.get("name"), "version": f"{v.get('major')}.{v.get('minor')}.{v.get('patch')}",
                    "timestamp": d.get("timestamp"), "sha256": digest, "tokens_on_this_chain": len(tokens)}


# ================================================================================================
# Run
# ================================================================================================
def build(chain, chain_dir, results_dir, status_fn, receipts_fn, labels, workers, limit_chunks,
          min_coverage, labels_dir, log) -> dict:
    """Candidates, records, receipts and the old pair classes, as `approval_attribution.run`."""
    exch, label_prov = dr.load_exchange_addresses(chain, labels, labels_dir)
    win, jobs, scan = sa.scan_window(chain, chain_dir, results_dir, workers, limit_chunks)
    cand = sa.candidates(chain, scan["keys"], scan["masks"], status_fn, exch, min_coverage)
    keys, masks = cand["keys"], cand["masks"]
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
        codes[i] = (aa.PAIR_CODE[aa.pair_class(by_pair[j])] if j in by_pair
                    else aa.PAIR_CODE[aa.UNRESOLVED])
    return {"o_ids": cand["o_ids"], "s_ids": cand["s_ids"], "n_nodes": cand["n_nodes"],
            "codes": codes, "rows": rows, "need_idx": need_idx, "receipts": receipts,
            "window": {"blocks": win["window"], "chunks_used": win["chunks_used"],
                       "chunks_completed_on_disk": win["chunks_completed_on_disk"],
                       "corpus_complete": win["corpus_complete"], "limited_to_chunks": limit_chunks},
            "labels": label_prov,
            "candidates": {"pairs": int(m), "addresses": cand["n_nodes"],
                           "with_a_positive_registry_record": int(has_a.sum()),
                           "without": int(len(need_idx))},
            "records": row_stats, "receipt_stats": receipt_stats}


def class_counts(codes: np.ndarray) -> dict:
    return {c: int((codes == aa.PAIR_CODE[c]).sum()) for c in aa.PAIR_CLASSES}


def arms_of(o_ids, s_ids, n_nodes, codes, cap) -> dict:
    forged = codes == aa.PAIR_CODE[aa.FORGED]
    oc = codes == aa.PAIR_CODE[aa.OWNER_CAUSED]
    return {"no_forged": sa.heuristic(o_ids[~forged], s_ids[~forged], n_nodes, cap),
            "owner_caused": sa.heuristic(o_ids[oc], s_ids[oc], n_nodes, cap)}


def loss(o_ids, s_ids, n_nodes, codes, cap) -> dict:
    a = arms_of(o_ids, s_ids, n_nodes, codes, cap)
    c = sa.compare(a["no_forged"], a["owner_caused"], n_nodes)
    return {"arms": {k: v["summary"] for k, v in a.items()}, "comparison": c, "reading": c["reading"]}


def record_flags(rows, codes, need_idx, bodies, permit_ok) -> None:
    """Set r3 (owner_code) and r1 (owner_signed) on the records asked (in place)."""
    for r in rows:
        code = codes[need_idx[r["pair"]]]
        r["asked"] = code in (aa.PAIR_CODE[aa.UNRESOLVED], aa.PAIR_CODE[aa.FORGED])
        b = bodies.get(r["tx"]) if r["asked"] else None
        r["r3"] = bool(b is not None and b["to"] == r["owner"] and b["from"] != r["owner"])
        r["r1"] = bool(code == aa.PAIR_CODE[aa.UNRESOLVED] and permit_ok.get(id(r), False))


def classes_after(m, codes_old, rows, need_idx, use_r1=True, use_r3=True, listed=None) -> np.ndarray:
    """Pair classes after the evidence: a pair with an R1 or R3 record is the owner's; with
    `listed` (a set of token addresses) records of listed tokens are classed as registry ones."""
    codes = codes_old.copy()
    kinds: dict[int, set] = {}
    extra: set = set()
    for r in rows:
        k = r["class"]
        if listed is not None and r["token"] in listed and not r["registry"]:
            rec = None if (not r["zero"]) else r.get("_receipt")
            k = aa.row_class(r["owner"], True, r["zero"], r["log_index"], r["token"], rec)
        kinds.setdefault(r["pair"], set()).add(k)
        if (use_r1 and r["r1"]) or (use_r3 and r["r3"]):
            extra.add(r["pair"])
    for j, i in enumerate(need_idx.tolist()):
        if j in extra:
            codes[i] = aa.PAIR_CODE[aa.OWNER_CAUSED]
        elif listed is not None and j in kinds:
            codes[i] = aa.PAIR_CODE[aa.pair_class(kinds[j])]
    return codes


def describe_rows(rs: list[dict]) -> dict:
    return {"records": len(rs),
            "by_kind": dict(Counter(r["class"] for r in rs)),
            "by_token_class": dict(Counter(r["token_class"] for r in rs)),
            "of_positive_value": sum(1 for r in rs if not r["zero"]),
            "sent_by_the_named_spender": sum(1 for r in rs if r["sender"] == r["spender"]),
            "distinct_tokens": len({r["token"] for r in rs})}


def run(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts_fn, bodies_fn,
        calls_fn, traces_fn, listed: list[str], list_prov: dict, labels: str = "dune",
        workers: int = ep.DEFAULT_WORKERS, limit_chunks: int | None = None,
        min_coverage: float = sa.DEFAULT_MIN_COVERAGE, labels_dir: Path = dr.LABELS_DIR,
        log=print) -> dict:
    """`bodies_fn(hashes, expected_from) -> (bodies, stats incl. audit)`, `calls_fn(points) ->
    (answers, stats)`, `traces_fn(hashes) -> (traces, stats)` or None. Nothing is written."""
    t0 = time.time()
    b = build(chain, chain_dir, results_dir, status_fn, receipts_fn, labels, workers, limit_chunks,
              min_coverage, labels_dir, log)
    o_ids, s_ids, n_nodes, codes, rows, need_idx = (b["o_ids"], b["s_ids"], b["n_nodes"],
                                                    b["codes"], b["rows"], b["need_idx"])
    m = len(codes)
    U, F = aa.PAIR_CODE[aa.UNRESOLVED], aa.PAIR_CODE[aa.FORGED]
    for r in rows:
        item = b["receipts"].get(r["tx"])
        r["_receipt"] = item["receipt"] if item else None
    asked = [r for r in rows if codes[need_idx[r["pair"]]] in (U, F)]
    hashes = sorted({r["tx"] for r in asked})
    expected = {h: b["receipts"][h]["receipt"]["from"] for h in hashes if h in b["receipts"]}
    bodies, body_stats = bodies_fn(hashes, expected)

    # --- R1: permit candidates of the records of unresolved pairs, their state, verification ---
    cands = []
    for r in asked:
        if codes[need_idx[r["pair"]]] != U or r["tx"] not in bodies:
            continue
        for c in find_permits(bodies[r["tx"]]["input"], r["owner"], r["spender"]):
            cands.append((r, c))
    points = sorted({(r["token"], DOMAIN_SEPARATOR_DATA, r["block"] - 1) for r, _ in cands}
                    | {(r["token"], nonces_data(r["owner"]), r["block"] - 1)
                       for r, c in cands if c["form"] == "eip2612"})
    answers, call_stats = calls_fn(points)
    permit_ok: dict = {}
    verified = Counter()
    for r, c in cands:
        ds = answers.get((r["token"], DOMAIN_SEPARATOR_DATA, r["block"] - 1))
        ds_b = bytes.fromhex(ds[2:]) if db.is_word(ds) else None
        n0 = None
        if c["form"] == "eip2612":
            nv = answers.get((r["token"], nonces_data(r["owner"]), r["block"] - 1))
            n0 = int(nv, 16) if db.is_word(nv) else None
        if verify_permit(c, r["owner"], r["spender"], ds_b, n0):
            permit_ok[id(r)] = True
            verified[c["form"]] += 1
    record_flags(rows, codes, need_idx, bodies, permit_ok)

    # --- classes and arms ----------------------------------------------------------------------
    listed_set = set(listed)
    variants = {"old": codes,
                "primary": classes_after(m, codes, rows, need_idx),
                "r1_only": classes_after(m, codes, rows, need_idx, use_r3=False),
                "listed": classes_after(m, codes, rows, need_idx, listed=listed_set)}
    raw = sa.heuristic(o_ids, s_ids, n_nodes, RECORD_LIMIT)
    pid = o_ids.astype(np.int64) * n_nodes + s_ids
    raw_kept = np.isin(pid, raw["ko"] * np.int64(n_nodes) + raw["ks"])
    per_limit = {str(cap): {name: loss(o_ids, s_ids, n_nodes, c, cap) for name, c in variants.items()}
                 for cap in LIMITS}
    ten = per_limit[str(RECORD_LIMIT)]
    pair_r1 = np.zeros(m, bool)
    pair_r3 = np.zeros(m, bool)
    for r in rows:
        if r["r1"]:
            pair_r1[need_idx[r["pair"]]] = True
        if r["r3"]:
            pair_r3[need_idx[r["pair"]]] = True
    unres, forged = codes == U, codes == F
    resolution = {
        "unresolved_pairs": int(unres.sum()), "in_the_raw_output": int((unres & raw_kept).sum()),
        "by_r1": int((unres & pair_r1).sum()), "by_r3": int((unres & pair_r3).sum()),
        "by_either": int((unres & (pair_r1 | pair_r3)).sum()),
        "by_r1_in_the_raw_output": int((unres & pair_r1 & raw_kept).sum()),
        "by_r3_in_the_raw_output": int((unres & pair_r3 & raw_kept).sum()),
        "by_either_in_the_raw_output": int((unres & (pair_r1 | pair_r3) & raw_kept).sum()),
        "permit_candidates": len(cands), "permits_verified_by_form": dict(verified),
        "records_with_a_verified_permit": sum(1 for r in rows if r["r1"]),
        "records_sent_to_the_owner": sum(1 for r in rows if r["r3"]),
    }
    contradicted = int((forged & pair_r3).sum())
    f1 = {"forged_pairs": int(forged.sum()), "records_asked": sum(1 for r in asked if codes[need_idx[r["pair"]]] == F),
          "contradicted_pairs": contradicted,
          "contradicted_in_the_raw_output": int((forged & pair_r3 & raw_kept).sum()),
          "reading": HOLDS if contradicted == 0 else f"contradicted for {contradicted} pairs"}
    l1 = ten["primary"]["reading"]
    readings = {
        "F1": f1["reading"],
        "L0": ten["old"]["reading"],
        "L1": l1, "L1_text": L1_TEXT.get(l1, l1),
        "S": ten["listed"]["reading"],
        "S_label": f"trusts the code of {len(listed_set)} listed tokens",
    }
    lst = variants["listed"]
    sensitivity = {"listed_tokens": len(listed_set), "list": list_prov,
                   "pairs_to_owner_caused": int(((codes != aa.PAIR_CODE[aa.OWNER_CAUSED])
                                                 & (lst == aa.PAIR_CODE[aa.OWNER_CAUSED])).sum()),
                   "pairs_to_forged": int(((codes != F) & (lst == F)).sum()),
                   "pairs": class_counts(lst)}
    still = variants["primary"] == U
    remaining = [r for r in rows if still[need_idx[r["pair"]]] and raw_kept[need_idx[r["pair"]]]]

    # --- D2: traces of the records in the raw output (unresolved and forged pairs) ------------
    d2 = None
    if traces_fn is not None:
        targets = [r for r in asked if raw_kept[need_idx[r["pair"]]]]
        traces, trace_stats = traces_fn({r["tx"]: r["block"] for r in targets})
        d2 = describe_traces(targets, traces, b["receipts"], bodies,
                             trace_stats.get("first_traced_block", 0))
        d2["lookups"] = trace_stats

    return {
        "chain": chain,
        "question": "can the undecided pairs of the attribution be decided by evidence that does "
                    "not depend on a token's code, and what does the restricted heuristic lose",
        "design": {"file": "docs/EXPERIMENT_UNDECIDED.md", "sha256_expected": DESIGN_SHA256},
        "degree_limit": RECORD_LIMIT, "limits": list(LIMITS),
        "window": b["window"], "labels": b["labels"], "candidates": b["candidates"],
        "records": b["records"], "receipts": b["receipt_stats"],
        "transactions": body_stats, "state_calls": call_stats,
        "pairs": {name: class_counts(c) for name, c in variants.items()},
        "raw_arm": raw["summary"],
        "F1": f1, "resolution": resolution, "sensitivity_r2": sensitivity,
        "loss_at_the_limit_of_ten": ten,
        "loss_at_each_limit": {k: {n: {"reading": v[n]["reading"]} for n in v} for k, v in per_limit.items()},
        "readings": readings,
        "undecided_in_the_raw_output_after_r1_r3": {
            "pairs": int((still & raw_kept).sum()), **describe_rows(remaining)},
        "traces": d2,
        "seconds": round(time.time() - t0, 1),
    }


def describe_traces(targets: list[dict], traces: dict, receipts: dict, bodies: dict,
                    first_block: int = 0) -> dict:
    """D2: for each traced record, the caller of its emitting call, matched by rank among the
    identical Approval logs (token, owner, spender) of the transaction."""
    out = Counter()
    for r in targets:
        if r["block"] < first_block:
            out["before_the_first_traced_block"] += 1
            continue
        t = traces.get(r["tx"])
        if t is None:
            out["not_traced"] += 1
            continue
        rec = receipts.get(r["tx"], {}).get("receipt", {})
        same = sorted(a[0] for a in rec.get("approvals", [])
                      if a[1] == r["token"] and a[2] == r["owner"] and a[3] == r["spender"])
        rank = same.index(r["log_index"]) if r["log_index"] in same else None
        logs = [a for a in t["approvals"] if a[0] == r["token"] and a[1] == r["owner"] and a[2] == r["spender"]]
        if rank is None or rank >= len(logs) or len(logs) != len(same):
            out["not_matched"] += 1
            continue
        caller = logs[rank][3]
        body = bodies.get(r["tx"], {})
        who = ("owner" if caller == r["owner"] else "named_spender" if caller == r["spender"]
               else "transaction_sender" if caller == body.get("from") else "other" if caller else "unknown")
        out[f"caller_{who}"] += 1
        if r["owner"] in t["code_ran"]:
            out["owner_code_ran"] += 1
            if not r["r3"]:
                out["owner_code_ran_not_seen_by_r3"] += 1
        if caller == r["owner"] and not r["r3"]:
            out["caller_owner_not_seen_by_r3"] += 1
    return {"records": len(targets), **dict(out)}


# ================================================================================================
# Validation, artefact
# ================================================================================================
def design_sha256(path: Path = DESIGN) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def validate(result: dict, aa_artefact: dict | None, of_record: bool, design_digest: str | None) -> dict:
    p, t, s = result["pairs"], result["transactions"], result["state_calls"]
    cand = result["candidates"]["pairs"]
    oc, fg = aa.OWNER_CAUSED, aa.FORGED
    checks = {
        "design_unchanged": design_digest == DESIGN_SHA256 or not of_record,
        "every_transaction_body_answered": t["missing"] == 0,
        "no_body_with_another_sender": not any(t.get("rejected_for_another_sender", {}).values()),
        "transaction_audit_checked_something": t["transactions"] == 0
        or t.get("audit", {}).get("checked", 0) > 0
        or (t.get("audit", {}).get("note") == "offline" and not of_record),
        "every_state_call_answered": s["missing"] == 0,
        "no_receipt_missing": result["receipts"]["missing"] == 0
        and result["records"]["by_class"][aa.NO_RECEIPT] == 0,
        "classes_add_up": all(sum(v.values()) == cand for v in p.values()),
        "owner_caused_grows_and_forged_shrinks": p["primary"][oc] >= p["old"][oc]
        and p["primary"][fg] <= p["old"][fg] and p["r1_only"][oc] <= p["primary"][oc],
    }
    if aa_artefact is None:
        checks["old_classes_equal_the_attribution"] = not of_record
        agreement = "no attribution artefact for this window on disk"
    else:
        ten = result["loss_at_the_limit_of_ten"]["old"]["arms"]
        checks["old_classes_equal_the_attribution"] = bool(
            aa_artefact["window"]["blocks"] == result["window"]["blocks"]
            and aa_artefact["pairs"] == p["old"]
            and aa_artefact["records"]["by_class"] == result["records"]["by_class"]
            and aa_artefact["arms"]["no_forged"] == ten["no_forged"]
            and aa_artefact["arms"]["owner_caused"] == ten["owner_caused"]
            and aa_artefact["arms"]["raw"] == result["raw_arm"])
        agreement = "compared with the attribution artefact of the same window"
    return {"ok": all(checks.values()), "checks": checks, "attribution": agreement}


def manifest(chain_dir: Path, design_digest: str | None) -> dict:
    base = aa.manifest(chain_dir)
    for s in ("undecided_pairs.py", "defence_baselines.py"):
        base["scripts_sha256"][s] = hashlib.sha256((HERE / s).read_bytes()).hexdigest()
    base["design_sha256"] = design_digest
    return base


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--cache-dir", default=str(HERE.parent / "data"))
    ap.add_argument("--token-list", default=str(TOKEN_LIST))
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None,
                    help="use only the newest N completed chunks (always a pilot)")
    ap.add_argument("--min-coverage", type=float, default=sa.DEFAULT_MIN_COVERAGE)
    ap.add_argument("--of-record", action="store_true")
    ap.add_argument("--offline", action="store_true", help="every lookup from the caches only")
    a = ap.parse_args(argv)
    if a.of_record and a.limit_chunks:
        ap.error("--of-record and --limit-chunks exclude each other")
    if a.chain not in TX_ENDPOINTS:
        ap.error(f"no transaction endpoints for {a.chain}")
    chain_dir = Path(a.approvals_dir) / a.chain
    cache = Path(a.cache_dir)
    tx_eps = TX_ENDPOINTS[a.chain]
    state_eps = [Endpoint(e.url, e.batch, e.pace if e.pace is not None else db.PACE_SECONDS, e.from_block)
                 for e in db.flat_endpoints(db.STATE_ENDPOINTS[a.chain])]
    canary = db.CANARY[a.chain]
    listed, list_prov = listed_tokens(Path(a.token_list), a.chain)

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    def receipts_fn(hashes):
        # The run of record needs only cached receipts (the attribution of record fetched them all).
        # A pilot window can need receipts the attribution never asked for (a pair with a positive
        # registry record in the full history may have none inside the window); those are fetched
        # from the attribution's endpoints and appended to its cache.
        return aa.fetch_receipts(hashes, aa.RECEIPT_ENDPOINTS[a.chain], aa.receipt_call,
                                 cache / "receipts" / f"{a.chain}.jsonl", offline=a.offline,
                                 log=lambda *_: None)

    def bodies_fn(hashes, expected):
        have, stats = fetch_transactions(hashes, tx_eps, rpc_call, expected,
                                         cache / "transactions" / f"{a.chain}.jsonl", a.offline)
        stats["audit"] = ({"checked": 0, "note": "offline"} if a.offline
                          else audit_transactions(have, tx_eps, rpc_call))
        stats["endpoints"] = [e.url for e in tx_eps]
        return have, stats

    def calls_fn(points):
        return fetch_calls(points, state_eps, rpc_call, canary, cache / "calls" / f"{a.chain}.jsonl",
                           a.offline)

    traces_fn = None
    if a.chain in TRACE_ENDPOINTS:
        def traces_fn(blocks):
            return fetch_traces(blocks, TRACE_ENDPOINTS[a.chain], rpc_call,
                                cache / "traces" / f"{a.chain}.jsonl", a.offline)

    result = run(a.chain, chain_dir, Path(a.results_dir), status_fn, receipts_fn, bodies_fn,
                 calls_fn, traces_fn, listed, list_prov, a.labels, a.workers, a.limit_chunks,
                 a.min_coverage)
    result["run_status"] = "of record" if a.of_record else "pilot"
    digest = design_sha256()
    out_dir = Path(a.out_dir)
    aa_path = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"],
                                         not a.of_record, True)
    aa_artefact = json.loads(aa_path.read_text()) if aa_path.exists() else None
    result["validation"] = validate(result, aa_artefact, a.of_record, digest)
    result["manifest"] = manifest(chain_dir, digest)
    out = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], not a.of_record,
                                     result["validation"]["ok"], stem="undecided_pairs")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    rd = result["readings"]
    print(f"{a.chain} [{result['run_status']}] window {result['window']['blocks']}: validation "
          f"{'ok' if result['validation']['ok'] else 'FAILED'}; F1 {rd['F1']}; L0 {rd['L0']}; "
          f"L1 {rd['L1']} ({rd['L1_text']}); S {rd['S']} ({rd['S_label']}) -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
