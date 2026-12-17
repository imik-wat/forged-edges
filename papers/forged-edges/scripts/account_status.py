#!/usr/bin/env python3
"""Account type and activity for a set of addresses, from independent public endpoints.

Purpose
-------
Victor's self-authorization heuristic (FC 2020, Section 5.3) keeps Approval events "between active
EOA addresses". Section 4.1 of that paper defines the terms: an address is an EOA or a smart
contract, and "If an address was never source of a transaction, we define it as inactive". This
module answers both questions for an address with `eth_getCode` and `eth_getTransactionCount`.

Kinds
-----
contract      code is deployed at the address
eoa_active    no code, nonce > 0 (the address has been the source of a transaction)
eoa_inactive  no code, nonce 0
An EIP-7702 delegation designator (0xef0100 followed by twenty bytes) is not a contract: the
account is still controlled by its key, so it is classified by its nonce.

Which answers are believed
--------------------------
The dangerous answers are the empty ones. A throttled endpoint can answer "0x" for a live contract
(`analysis/src/codemeta.py` documents the case), and here that would turn a router into an "EOA
spender". So:
- deployed code and a non-zero nonce are positive observations and are believed from one endpoint;
- every answer that is not `contract` is asked again on a DIFFERENT endpoint, and the final kind is
  the more positive of the two (contract > eoa_active > eoa_inactive);
- an address no endpoint answered, or whose empty answer no second endpoint confirmed, is
  UNRESOLVED: it is returned as None, counted, and never cached;
- two endpoints that disagree are counted, and `resolve` raises when the share of disagreements
  among confirmed addresses exceeds MAX_DISAGREEMENT_SHARE, because the argument "both would have
  to lie about the same address" needs lying to be rare.
An endpoint is used only after it has answered `eth_chainId` with the expected chain, and fewer
than two usable endpoints raises: one endpoint cannot confirm itself.

Code-presence probe (added 2026-11-16)
--------------------------------------
Two calls per address were too many for the public endpoints: the first 20,000 lookups took 96
minutes, most batches being refused with HTTP 429, and 98% of the addresses were contracts whose
full code was downloaded only to see that it is not empty. `resolve` therefore asks first with one
`eth_call` per PROBE_BATCH addresses. The call has no `to` field, so the node runs PROBE_PROGRAM as
init code; the program reads EXTCODESIZE and the first three code bytes of every address appended
to it and returns eight bytes per address. What the probe's answers are taken to mean:
- code that is not empty and does not start with 0xef: a contract. A positive observation,
  believed from one endpoint as deployed code already was;
- no code, shown by TWO different endpoints: an account without code. Only its nonce is then
  asked (`eth_getTransactionCount`): a non-zero nonce is believed from one endpoint, a zero nonce
  only when a second endpoint also gives it. This is the rule above with the two code answers
  taken from the probe instead of `eth_getCode`;
- everything else (code starting with 0xef, which covers EIP-7702 designators and Arbitrum Stylus
  programs; no code shown by one endpoint only; two endpoints that contradict each other; no
  well-formed answer): the two-call path above, unchanged.
Three guards keep an empty answer from the probe honest. Every probe call carries a canary, an
address known to hold code on the chain (PROBE_CANARY), and an answer that shows the canary empty
is refused whole. `resolve` raises when the two probes contradict each other on more than
MAX_DISAGREEMENT_SHARE of the addresses one of them called empty. And of the contracts the probe
reports in a slice, a fixed random sample of AUDIT_SAMPLE is asked again with `eth_getCode`;
`resolve` raises, before anything from that slice is cached, if one of them comes back as an
account without code or if none could be checked.
Measured on 2026-11-16 against 1,000 addresses already classified by the two-call path: no
difference, 0.3 s for the call.

Endpoints (measured 2026-11-17)
-------------------------------
The public endpoints answer a fixed number of CALLS per second whatever the batch size:
arb1.arbitrum.io about 5, publicnode about 8 to 10, api.zan.top about 30, blastapi more than 180
(25 s of nonce batches each). 40,002 owner lookups through the first two took 4.4 hours.
ENDPOINT_TABLE lists the endpoints with a weight in proportion to that rate; the weight sets the
share of first asks an endpoint receives, and a confirmation goes to the next endpoint in the
list. api.zan.top does not answer the probe and is not sent it.

Optimism (measured 2026-11-18 with 1,000 owners of the newest chunk): the probe is answered by
publicnode, drpc and mainnet.optimism.io with identical categories for all 1,000 addresses, and
not by api.zan.top (HTTP 403). Batches of 50 calls are answered by publicnode (about 320 calls per
second) and api.zan.top (about 30). mainnet.optimism.io accepts batches of at most 10 calls and
drpc of at most 3 (about 5 calls per second). An endpoint therefore carries two more facts:
`lookups`, whether it is asked for code and nonces at all, and `max_calls`, the largest batch it
accepts. drpc and mainnet.optimism.io serve the probe only; the rate of mainnet.optimism.io could
not be measured while the pull was using it, and it becomes a third endpoint for code and nonces
(with `max_calls=10`) only after that measurement. op-pokt.nodies.app is not used although it
answered batches of 10 quickly: asked for the logs of older blocks it returned an empty list
where three other sources agreed on hundreds of logs, and an endpoint that answers "nothing"
for what it does not hold must not be asked whether an account is empty. 70 of the 1,000
addresses held code starting with 0xef (EIP-7702 designators), so the two-call path carries more
of the work than on Arbitrum.

Base (measured 2026-12-01 with 1,000 owners, 500 of an old and 500 of the newest chunk; record in
forged_edges_runs/base/endpoint_probe/): the probe with the Multicall3 canary is answered by
publicnode, drpc, blastapi, mainnet.base.org, 1rpc and meowrpc with identical categories for all
998 distinct addresses, and not by api.zan.top. Nonce batches of 50 are answered by publicnode,
blastapi and api.zan.top. A single burst gave publicnode about 320 calls per second, but under
sustained load (15 batches in a row, during the first pilot) it answered about 9, blastapi about
194 and api.zan.top about 52; the weights and the order follow the sustained rates. drpc answers no
batch of 10 and only part of the batches of 3; mainnet.base.org limits a client to 25 requests a
second and left half of the batches of 50 short; both serve the probe only. 207 of the 998
addresses held code starting with 0xef, more than on Optimism. base.llamarpc.com did not
identify the chain; 1rpc and meowrpc answered few nonce batches and are not used.

Ethereum (E18, measured 2026-12-10 with 629 owners of the Approval logs of 1 June 2017, 40
transactions of that day and 40 of 30 November 2026; record in
forged_edges_runs/eth_aws/endpoint_probe/): the probe with the Multicall3 canary is answered by
publicnode, mevblocker and tenderly with identical categories for all 629 addresses, and not by
api.zan.top, blastapi, drpc, merkle, flashbots or nodies. Nonce batches of 50 are answered by
publicnode (about 5.6 addresses a second over 13 batches in a row), mevblocker (3.6) and
api.zan.top (2.6, 500 of 629); tenderly answers none and serves the probe only. blastapi hit its
compute-unit limit; flashbots, nodies, drpc and merkle answered no batch.

Inputs: lower- or mixed-case 0x addresses, a chain key. Outputs: {address: kind or None} with one
entry for every distinct address requested, plus counts. Side effect: a JSON cache
(`data/account_status/<chain>.json`) holding resolved kinds only.
Limits: the state is the node's state at lookup time, not at the time of the event that named the
address. An address that received code later counts as a contract, and an address that sent its
first transaction later counts as active. The lookup times are stored in the cache's `lookups`.
Complexity: two probe calls per PROBE_BATCH addresses; then one nonce call for an active EOA, two
for an inactive one, and two calls per endpoint asked for every address left to the two-call path.
Dependencies: `analysis/src/token_meta.py` (transport, endpoint lists). Network: public RPC only.
"""
from __future__ import annotations

import json
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO / "analysis") not in sys.path:
    sys.path.insert(0, str(REPO / "analysis"))

CONTRACT, EOA_ACTIVE, EOA_INACTIVE = "contract", "eoa_active", "eoa_inactive"
RANK = {EOA_INACTIVE: 0, EOA_ACTIVE: 1, CONTRACT: 2}          # higher = more positive
CACHE_CODE = {CONTRACT: "c", EOA_ACTIVE: "a", EOA_INACTIVE: "i"}
CACHE_KIND = {v: k for k, v in CACHE_CODE.items()}
EIP7702_PREFIX = "ef0100"
EIP7702_HEXLEN = 2 * 23                    # three-byte marker + twenty-byte address
CHAIN_ID_HEX = {"arbitrum-one": "0xa4b1", "optimism": "0xa", "base": "0x2105",
                "zksync-era": "0x144", "eth": "0x1"}
BATCH_ADDRESSES = 25                       # 50 calls: the largest batch arb1.arbitrum.io answered
PAUSE_SECONDS = 0.2
MAX_ENDPOINT_FAILURES = 5                  # consecutive empty batches before an endpoint is left
MAX_DISAGREEMENT_SHARE = 0.01
SLICE_ADDRESSES = 20_000                   # the cache is saved after every slice
RPC_RETRIES = 4
CACHE_DIR = Path(__file__).resolve().parents[1] / "data" / "account_status"
ADDRESS_BYTES = 20
PROBE_BATCH = 1_000                        # addresses per probe call (answered in 0.3 s, measured)
PROBE_RECORD = 8                           # bytes returned per address: uint32 size, 3 code bytes, 0
PROBE_SENDER = "0x00000000000000000000000000000000000a11ce"   # any account that never deployed
MAX_INITCODE_BYTES = 49_152                # EIP-3860
MAX_RETURNED_BYTES = 24_576                # EIP-170: what init code returns is stored as code
AUDIT_SAMPLE = 100                         # probe contracts re-asked with eth_getCode, per slice
AUDIT_SEED = 20261116
PROBE_CONTRACT, PROBE_EMPTY, PROBE_OTHER = "code", "empty", "other"
NONCE_BATCH = 50                           # 50 calls, as in a two-call batch of BATCH_ADDRESSES
# An address that holds code on the chain (Multicall3); sent with every probe call.
PROBE_CANARY = {"arbitrum-one": "0xca11bde05977b3631167028862be2a173976ca11",
                "optimism": "0xca11bde05977b3631167028862be2a173976ca11",
                "base": "0xca11bde05977b3631167028862be2a173976ca11",
                "eth": "0xca11bde05977b3631167028862be2a173976ca11"}


@dataclass(frozen=True)
class Endpoint:
    """A public endpoint. `weight`: share of first asks, in proportion to the calls per second it
    answered when measured. `probe`: whether it answers the code-presence probe. `lookups`:
    whether it is asked for code and nonces (False: the probe only). `max_calls`: the largest
    JSON-RPC batch it accepts, in calls; None when it takes the module's batches whole."""
    url: str
    weight: int = 1
    probe: bool = True
    lookups: bool = True
    max_calls: int | None = None


# Measured on 2026-11-17, see the module docstring. The order matters: a confirmation goes to the
# next endpoint in the list, so the two fastest come first.
ENDPOINT_TABLE = {"arbitrum-one": [
    Endpoint("https://arbitrum-one.public.blastapi.io", weight=18),
    Endpoint("https://api.zan.top/arb-one", weight=3, probe=False),
    Endpoint("https://arbitrum-one-rpc.publicnode.com", weight=1),
    Endpoint("https://arb1.arbitrum.io/rpc", weight=1),
], "optimism": [                              # measured on 2026-11-18, see the module docstring
    Endpoint("https://optimism-rpc.publicnode.com", weight=10),
    Endpoint("https://api.zan.top/opt-mainnet", weight=1, probe=False),
    Endpoint("https://optimism.drpc.org", lookups=False),
    Endpoint("https://mainnet.optimism.io", lookups=False),
], "base": [                                  # measured on 2026-12-01, see the module docstring
    Endpoint("https://base-mainnet.public.blastapi.io", weight=20),
    Endpoint("https://api.zan.top/base-mainnet", weight=5, probe=False),
    Endpoint("https://base-rpc.publicnode.com", weight=1),
    Endpoint("https://base.drpc.org", lookups=False),
    Endpoint("https://mainnet.base.org", lookups=False),
], "eth": [                                   # measured on 2026-12-10, see the module docstring
    Endpoint("https://ethereum-rpc.publicnode.com", weight=6),
    Endpoint("https://rpc.mevblocker.io", weight=4),
    Endpoint("https://api.zan.top/eth-mainnet", weight=3, probe=False),
    Endpoint("https://mainnet.gateway.tenderly.co", lookups=False),
]}

_OPCODES = {"ADD": 0x01, "MUL": 0x02, "SUB": 0x03, "DIV": 0x04, "LT": 0x10, "ISZERO": 0x15,
            "OR": 0x17, "SHL": 0x1b, "SHR": 0x1c, "CODESIZE": 0x38, "CODECOPY": 0x39,
            "EXTCODESIZE": 0x3b, "EXTCODECOPY": 0x3c, "MLOAD": 0x51, "MSTORE": 0x52, "JUMP": 0x56,
            "JUMPI": 0x57, "JUMPDEST": 0x5b, "DUP2": 0x81, "DUP4": 0x83, "RETURN": 0xf3}
_PUSH1, _PUSH2 = 0x60, 0x61

# The probe, as init code. Layout of a call: this program, then the addresses, 20 bytes each.
# Memory: 0x00 word receives an address (bytes 12..31); 0x20 word receives the first three code
# bytes (bytes 0..2, the rest stays zero); the output starts at 0x40, eight bytes per address. Each
# MSTORE writes 32 bytes of which the next one overwrites the last 24, so only the eight leading
# bytes of every word survive: (size << 224) | (first three bytes << 200).
# The stack holds the index i; comments show the stack after the line.
_PROBE_SOURCE = [
    ("push1", 0),                                                       # i
    ("label", "loop"),
    ("push1", ADDRESS_BYTES), ("push2", "PROGLEN"), "CODESIZE", "SUB", "DIV",   # i n
    "DUP2", "LT", "ISZERO", ("push2", "done"), "JUMPI",                 # i        (leave if i >= n)
    ("push1", ADDRESS_BYTES), "DUP2", ("push1", ADDRESS_BYTES), "MUL",
    ("push2", "PROGLEN"), "ADD", ("push1", 12), "CODECOPY",             # i        (address -> 0x0c)
    ("push1", 0), "MLOAD",                                              # i addr
    ("push1", 3), ("push1", 0), ("push1", 0x20), "DUP4", "EXTCODECOPY",  # i addr   (3 bytes -> 0x20)
    "EXTCODESIZE", ("push1", 224), "SHL",                               # i size<<224
    ("push1", 0x20), "MLOAD", ("push1", 32), "SHR", "OR",               # i record
    "DUP2", ("push1", PROBE_RECORD), "MUL", ("push1", 0x40), "ADD", "MSTORE",   # i
    ("push1", 1), "ADD", ("push2", "loop"), "JUMP",                     # i+1
    ("label", "done"),
    ("push1", PROBE_RECORD), "MUL", ("push1", 0x40), "RETURN",          # return(0x40, 8 n)
]


def _assemble(source: list) -> bytes:
    """Bytecode for a list of opcode names, ("push1", int), ("push2", int or label) and
    ("label", name) items. A label is a JUMPDEST; "PROGLEN" is the length of the whole program.
    Raises KeyError on an unknown opcode or label and ValueError on a value that does not fit."""
    def width(item) -> int:
        return 1 if isinstance(item, str) or item[0] == "label" else {"push1": 2, "push2": 3}[item[0]]
    labels, pos = {"PROGLEN": sum(width(i) for i in source)}, 0
    for item in source:
        if not isinstance(item, str) and item[0] == "label":
            labels[item[1]] = pos
        pos += width(item)
    out = bytearray()
    for item in source:
        if isinstance(item, str):
            out.append(_OPCODES[item])
        elif item[0] == "label":
            out.append(_OPCODES["JUMPDEST"])
        else:
            value = labels[item[1]] if isinstance(item[1], str) else item[1]
            size = width(item) - 1
            if not 0 <= value < 256 ** size:
                raise ValueError(f"{item}: value does not fit in {size} byte(s)")
            out += bytes([_PUSH1 if size == 1 else _PUSH2]) + value.to_bytes(size, "big")
    return bytes(out)


PROBE_PROGRAM = _assemble(_PROBE_SOURCE)
PROBE_MAX_ADDRESSES = min((MAX_INITCODE_BYTES - len(PROBE_PROGRAM)) // ADDRESS_BYTES,
                          MAX_RETURNED_BYTES // PROBE_RECORD)


def classify_account(code_hex: str, nonce_hex: str) -> str:
    """Kind of an account from its code and nonce as a node returns them.

    Raises ValueError (or TypeError for a non-string) on anything that is not 0x-prefixed hex, so
    that a malformed answer is never read as an empty one.
    """
    if not code_hex.startswith("0x") or not nonce_hex.startswith("0x"):
        raise ValueError("answer without 0x prefix")
    body = code_hex[2:].lower()
    bytes.fromhex(body)                                   # raises on malformed or odd-length hex
    nonce = int(nonce_hex, 16)
    delegated = len(body) == EIP7702_HEXLEN and body.startswith(EIP7702_PREFIX)
    if body and not delegated:
        return CONTRACT
    return EOA_ACTIVE if nonce > 0 else EOA_INACTIVE


def probe_calldata(addresses: list[str]) -> str:
    """Init code of one probe call, as 0x hex: the program followed by the addresses.

    Raises ValueError for an address that is not 0x plus forty hex digits, and for more addresses
    than one call can carry (PROBE_MAX_ADDRESSES).
    """
    if len(addresses) > PROBE_MAX_ADDRESSES:
        raise ValueError(f"{len(addresses)} addresses in one probe call; the limit is "
                         f"{PROBE_MAX_ADDRESSES}")
    body = []
    for a in addresses:
        if not isinstance(a, str) or len(a) != 2 + 2 * ADDRESS_BYTES or not a.startswith("0x"):
            raise ValueError(f"not an address: {a!r}")
        body.append(bytes.fromhex(a[2:]).hex())                # raises on anything but hex
    return "0x" + PROBE_PROGRAM.hex() + "".join(body)


def decode_probe(result_hex: str, n: int) -> list[tuple[int, bytes]]:
    """[(code size, first three code bytes)] for the `n` addresses of one probe call.

    Raises ValueError (TypeError for a non-string) unless the answer is 0x hex of exactly
    PROBE_RECORD * n bytes whose records are consistent: the padding byte is zero and the bytes
    past the end of a code shorter than three bytes are zero. A truncated or shifted answer is
    therefore refused whole and never read as "no code".
    """
    if not result_hex.startswith("0x"):
        raise ValueError("probe answer without 0x prefix")
    raw = bytes.fromhex(result_hex[2:])
    if len(raw) != PROBE_RECORD * n:
        raise ValueError(f"probe answer has {len(raw)} bytes, expected {PROBE_RECORD * n}")
    out = []
    for i in range(n):
        rec = raw[PROBE_RECORD * i:PROBE_RECORD * (i + 1)]
        size, head = int.from_bytes(rec[:4], "big"), rec[4:7]
        if rec[7] or any(head[size:]):
            raise ValueError(f"probe record {i} is inconsistent: {rec.hex()}")
        out.append((size, head))
    return out


def probe_category(size: int, head: bytes) -> str:
    """What one probe record shows: PROBE_EMPTY (no code), PROBE_CONTRACT (code that cannot be a
    delegation designator) or PROBE_OTHER (code starting with 0xef: EIP-7702 designators and
    Arbitrum Stylus programs, which only the two-call path can tell apart)."""
    if size == 0:
        return PROBE_EMPTY
    return PROBE_OTHER if head[0] == 0xEF else PROBE_CONTRACT


def _default_call(calls: list[dict], url: str) -> list:
    from src.token_meta import _rpc_batch
    return _rpc_batch(calls, url, retries=RPC_RETRIES)


def ask_probe(addresses: list[str], url: str, call=None, canary: str | None = None) -> dict[str, str]:
    """One probe call against one endpoint: {address: probe category} for all the addresses, or
    {} when the endpoint gave no well-formed answer.

    With `canary` (an address known to hold code) the call carries it as one more address and the
    whole answer is refused unless it shows the canary's code: a node that ran the probe against
    missing state would report every account empty. `call(calls, url) -> list` is injectable.
    """
    sent = list(addresses) + ([canary] if canary else [])
    resp = (call or _default_call)(
        [{"jsonrpc": "2.0", "id": "p", "method": "eth_call",
          "params": [{"from": PROBE_SENDER, "data": probe_calldata(sent)}, "latest"]}], url)
    first = resp[0] if resp and isinstance(resp[0], dict) else {}
    if "error" in first:
        return {}
    try:
        records = decode_probe(first.get("result"), len(sent))
    except (ValueError, TypeError, AttributeError):
        return {}
    if canary and probe_category(*records[-1]) != PROBE_CONTRACT:
        return {}
    return {a: probe_category(size, head) for a, (size, head) in zip(addresses, records)}


def ask_nonces(addresses: list[str], url: str, call=None) -> dict[str, str]:
    """One batch of `eth_getTransactionCount`: {address: eoa_active or eoa_inactive} for the
    addresses that got a well-formed answer. Only for accounts already shown to hold no code."""
    resp = (call or _default_call)(
        [{"jsonrpc": "2.0", "id": f"n{j}", "method": "eth_getTransactionCount",
          "params": [a, "latest"]} for j, a in enumerate(addresses)], url)
    by_id = {r.get("id"): r.get("result") for r in resp
             if isinstance(r, dict) and "error" not in r}
    out = {}
    for j, a in enumerate(addresses):
        try:
            out[a] = classify_account("0x", by_id.get(f"n{j}"))
        except (ValueError, TypeError, AttributeError):
            continue
    return out


def ask_batch(addresses: list[str], url: str) -> dict[str, str]:
    """One JSON-RPC batch against one endpoint: {address: kind} for the addresses it answered.

    An address is absent from the result unless BOTH calls returned well-formed hex. Absent means
    "no answer"; it is never turned into an empty one.
    """
    from src.token_meta import _rpc_batch

    calls = []
    for j, a in enumerate(addresses):
        calls.append({"jsonrpc": "2.0", "id": f"c{j}", "method": "eth_getCode",
                      "params": [a, "latest"]})
        calls.append({"jsonrpc": "2.0", "id": f"n{j}", "method": "eth_getTransactionCount",
                      "params": [a, "latest"]})
    by_id = {r.get("id"): r.get("result") for r in _rpc_batch(calls, url, retries=RPC_RETRIES)
             if isinstance(r, dict) and "error" not in r}
    out = {}
    for j, a in enumerate(addresses):
        try:
            out[a] = classify_account(by_id.get(f"c{j}"), by_id.get(f"n{j}"))
        except (ValueError, TypeError, AttributeError):
            continue
    return out


def verify_endpoints(endpoints: list[str], chain: str, call=None) -> list[str]:
    """The endpoints that answer `eth_chainId` with this chain's id, in the given order.

    Raises KeyError for a chain without a known id and RuntimeError when fewer than two endpoints
    qualify. `call(calls, url) -> list` is injectable for tests.
    """
    if call is None:
        from src.token_meta import _rpc_batch
        call = lambda calls, url: _rpc_batch(calls, url, retries=RPC_RETRIES)   # noqa: E731
    want = CHAIN_ID_HEX[chain]
    good = []
    for ep in endpoints:
        resp = call([{"jsonrpc": "2.0", "id": "id", "method": "eth_chainId", "params": []}], ep)
        got = resp[0].get("result") if resp and isinstance(resp[0], dict) else None
        if isinstance(got, str) and int(got, 16) == int(want, 16):
            good.append(ep)
    if len(good) < 2:
        raise RuntimeError(f"{chain}: {len(good)} of {len(endpoints)} endpoints identify the "
                           f"chain; two are needed to confirm an empty answer")
    return good


def limited(ask, calls_per_address: int, limits: dict[str, int], pause: float = 0.0):
    """`ask` with each endpoint's own batch limit: a function with the same signature.

    `limits`: {url: largest batch the endpoint accepts, in calls}. A batch for a listed endpoint
    is sent in pieces of at most limit // calls_per_address addresses (at least one) and the
    answers are merged; any other endpoint gets the batch whole. A piece that brings no answer
    ends the batch, so an endpoint that is down costs one request per batch, as without a limit;
    the addresses not asked stay unanswered and go to another endpoint. Between two pieces the
    function sleeps the share of `pause` that a piece is of the batch, which keeps the pause per
    call. Returns `ask` itself when `limits` is empty. Raises ValueError on a limit below 1 or on
    `calls_per_address` below 1.
    """
    if calls_per_address < 1:
        raise ValueError(f"calls per address must be positive, got {calls_per_address}")
    bad = {u: n for u, n in limits.items() if not isinstance(n, int) or isinstance(n, bool) or n < 1}
    if bad:
        raise ValueError(f"batch limits must be positive integers: {bad}")
    if not limits:
        return ask

    def inner(addresses: list[str], url: str) -> dict[str, str]:
        cap = limits.get(url)
        if cap is None:
            return ask(addresses, url)
        step = max(1, cap // calls_per_address)
        out: dict[str, str] = {}
        for i in range(0, len(addresses), step):
            got = ask(addresses[i:i + step], url)
            if not got:
                break
            out.update(got)
            if pause and i + step < len(addresses):
                time.sleep(pause * step / len(addresses))
        return out
    return inner


def sweep(addresses: list[str], url: str, ask, batch: int, pause: float,
          max_failures: int = MAX_ENDPOINT_FAILURES) -> dict[str, str]:
    """Ask one endpoint for every address, in batches. Stops early when `max_failures` batches in
    a row return nothing (the endpoint is treated as down for this call). Returns what it got."""
    out: dict[str, str] = {}
    failures = 0
    for i in range(0, len(addresses), batch):
        got = ask(addresses[i:i + batch], url)
        out.update(got)
        failures = 0 if got else failures + 1
        if failures >= max_failures:
            break
        if pause:
            time.sleep(pause)
    return out


def _parallel(jobs: dict[str, list[str]], ask, batch: int, pause: float) -> dict[str, dict]:
    """One thread per endpoint: {endpoint: [addresses]} -> {endpoint: {address: kind}}."""
    jobs = {ep: a for ep, a in jobs.items() if a}
    if not jobs:
        return {}
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futs = {ep: pool.submit(sweep, a, ep, ask, batch, pause) for ep, a in jobs.items()}
        return {ep: f.result() for ep, f in futs.items()}


def _first_answers(want: list[str], endpoints: list[str], ask, batch: int,
                   pause: float, weights: list[int] | None = None) -> dict[str, tuple]:
    """First answer for each address from any endpoint: {address: (answer, endpoint index)}.
    Every address has a fixed home endpoint and moves to the next one when it gets no answer, so
    a retry never returns to the endpoint that failed. Unanswered addresses are absent.
    `weights` (one positive integer per endpoint) sets the shares of home addresses; equal shares
    without it. Raises ValueError on weights that do not match the endpoints."""
    k = len(endpoints)
    if weights is None:
        weights = [1] * k
    if len(weights) != k or any(not isinstance(w, int) or w < 1 for w in weights):
        raise ValueError(f"weights {weights} do not match {k} endpoints")
    cycle = [i for i, w in enumerate(weights) for _ in range(w)]
    first: dict[str, tuple] = {}
    home = {a: cycle[i % len(cycle)] for i, a in enumerate(want)}
    remaining = want
    for rotation in range(k):
        if not remaining:
            break
        jobs: dict[str, list[str]] = {}
        for a in remaining:
            jobs.setdefault(endpoints[(home[a] + rotation) % k], []).append(a)
        for ep, answers in _parallel(jobs, ask, batch, pause).items():
            for a, answer in answers.items():
                first.setdefault(a, (answer, endpoints.index(ep)))
        remaining = [a for a in remaining if a not in first]
    return first


def _second_answers(need: list[str], first: dict[str, tuple], endpoints: list[str], ask,
                    batch: int, pause: float) -> dict:
    """An answer for each address of `need` from an endpoint OTHER than the one that gave its
    first answer: the next in the list, then the one after it. Unanswered addresses are absent."""
    k = len(endpoints)
    second: dict = {}
    for shift in range(1, k):
        if not need:
            break
        jobs: dict[str, list[str]] = {}
        for a in need:
            jobs.setdefault(endpoints[(first[a][1] + shift) % k], []).append(a)
        for answers in _parallel(jobs, ask, batch, pause).values():
            second.update(answers)
        need = [a for a in need if a not in second]
    return second


def probe_pass(addresses: list[str], endpoints: list[str], probe=ask_probe,
               batch: int = PROBE_BATCH, pause: float = PAUSE_SECONDS):
    """The probe on every address. Returns (contracts, empties, counts).

    `contracts`: set of addresses one endpoint showed to hold code that is not 0xef-prefixed.
    `empties`: list of addresses TWO different endpoints showed to hold no code.
    Every other address is left unclassified, for the two-call path. `counts` says why:
    probe_unanswered, probe_other (0xef code), probe_empty_unconfirmed (no second endpoint
    answered) and probe_empty_contradicted (the second endpoint showed code).
    """
    want = list(dict.fromkeys(a.lower() for a in addresses))
    first = _first_answers(want, endpoints, probe, batch, pause)
    claimed = [a for a in want if a in first and first[a][0] == PROBE_EMPTY]
    second = _second_answers(claimed, first, endpoints, probe, batch, pause)
    counts = {"probe_unanswered": len(want) - len(first),
              "probe_other": sum(1 for answer, _ in first.values() if answer == PROBE_OTHER),
              "probe_empty_unconfirmed": sum(1 for a in claimed if a not in second),
              "probe_empty_contradicted": sum(1 for a in claimed
                                              if a in second and second[a] != PROBE_EMPTY)}
    contracts = {a for a in want if a in first and first[a][0] == PROBE_CONTRACT}
    return contracts, [a for a in claimed if second.get(a) == PROBE_EMPTY], counts


def audit_probe(contracts, endpoints: list[str], ask=None, batch: int = BATCH_ADDRESSES,
                pause: float = PAUSE_SECONDS, sample: int = AUDIT_SAMPLE,
                seed: int = AUDIT_SEED) -> dict:
    """Ask a fixed random sample of the probe's contracts again through the two-call path.

    Returns {"sampled", "checked", "contradicted", "unanswered"}. Raises RuntimeError when a
    sampled address comes back as an account without code (two endpoints must say so for that
    answer to exist), or when the sample is not empty and none of it could be checked.
    """
    pool = sorted(contracts)
    picked = pool if len(pool) <= sample else random.Random(seed).sample(pool, sample)
    status = fetch_status(picked, endpoints, ask or ask_batch, batch, pause)[0] if picked else {}
    wrong = sorted(a for a, kind in status.items() if kind is not None and kind != CONTRACT)
    out = {"sampled": len(picked), "unanswered": sum(1 for k in status.values() if k is None),
           "contradicted": len(wrong)}
    out["checked"] = out["sampled"] - out["unanswered"]
    if wrong:
        raise RuntimeError(f"the probe reported {len(wrong)} of {out['checked']} audited addresses "
                           f"as contracts where eth_getCode on two endpoints finds no code: "
                           f"{wrong[:5]}")
    if picked and not out["checked"]:
        raise RuntimeError(f"none of the {len(picked)} audited probe contracts could be checked")
    return out


FINAL_FROM_CODE = frozenset({CONTRACT})        # two-call path: only deployed code needs no second
FINAL_FROM_NONCE = frozenset({EOA_ACTIVE})     # nonce path (no code already shown twice)


def fetch_status(addresses: list[str], endpoints: list[str], ask=ask_batch,
                 batch: int = BATCH_ADDRESSES, pause: float = PAUSE_SECONDS,
                 final: frozenset = FINAL_FROM_CODE, weights: list[int] | None = None):
    """Resolve addresses against at least two endpoints. Returns ({address: kind or None}, stats).

    Every distinct input address has an entry. See the module docstring for what is believed.
    `final`: the kinds believed from one endpoint; every other first answer is asked again on a
    different endpoint. `weights`: shares of first asks per endpoint (see `_first_answers`).
    """
    if len(endpoints) < 2:
        raise ValueError("at least two endpoints are required")
    want = list(dict.fromkeys(a.lower() for a in addresses))
    first = _first_answers(want, endpoints, ask, batch, pause, weights)
    second = _second_answers([a for a in want if a in first and first[a][0] not in final],
                             first, endpoints, ask, batch, pause)

    status: dict[str, str | None] = {}
    stats = {"asked": len(want), CONTRACT: 0, EOA_ACTIVE: 0, EOA_INACTIVE: 0,
             "unresolved_no_answer": 0, "unresolved_unconfirmed": 0, "confirmed_by_two": 0,
             "disagreements": {}}
    for a in want:
        if a not in first:
            status[a] = None
            stats["unresolved_no_answer"] += 1
            continue
        kind = first[a][0]
        if kind not in final:
            if a not in second:
                status[a] = None
                stats["unresolved_unconfirmed"] += 1
                continue
            stats["confirmed_by_two"] += 1
            other = second[a]
            if other != kind:
                key = f"{kind}|{other}"
                stats["disagreements"][key] = stats["disagreements"].get(key, 0) + 1
                kind = kind if RANK[kind] >= RANK[other] else other
        status[a] = kind
        stats[kind] += 1
    return status, stats


def load_cache(path: Path) -> tuple[dict[str, str], list]:
    """({address: kind}, lookups) from a cache file; empty when the file does not exist.
    Raises ValueError on an unknown kind code: a damaged cache must not be read as data."""
    if not Path(path).exists():
        return {}, []
    doc = json.loads(Path(path).read_text())
    bad = {v for v in doc["status"].values() if v not in CACHE_KIND}
    if bad:
        raise ValueError(f"{path}: unknown kind code(s) {sorted(bad)}")
    return {a: CACHE_KIND[v] for a, v in doc["status"].items()}, list(doc.get("lookups", []))


def save_cache(path: Path, chain: str, status: dict[str, str], lookups: list) -> None:
    """Write the cache through a temporary file, so an interrupted save leaves the old one."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"chain": chain, "note": "node state at lookup time; resolved kinds only",
           "lookups": lookups, "status": {a: CACHE_CODE[k] for a, k in status.items()}}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, separators=(",", ":")))
    os.replace(tmp, path)


def _merge_stats(total: dict, part: dict) -> None:
    """Add the counts of `part` to `total`, one level of nested count tables included."""
    for key, val in part.items():
        if isinstance(val, dict):
            target = total.setdefault(key, {})
            for d, n in val.items():
                target[d] = target.get(d, 0) + n
        else:
            total[key] = total.get(key, 0) + val


def resolve(addresses: list[str], chain: str, cache_path: Path | None = None,
            endpoints: list[str] | None = None, ask=ask_batch, offline: bool = False,
            slice_size: int = SLICE_ADDRESSES, batch: int = BATCH_ADDRESSES,
            pause: float = PAUSE_SECONDS, verify=verify_endpoints, log=print,
            probe=ask_probe, probe_batch: int = PROBE_BATCH, ask_nonce=ask_nonces,
            nonce_batch: int = NONCE_BATCH, canary: str | None = None):
    """Kinds for `addresses`, reading and extending the on-disk cache.

    Returns ({address: kind or None}, stats). `endpoints`: Endpoint objects or plain URLs;
    ENDPOINT_TABLE (or the chain's list in `token_meta`) when None. Code and nonces are asked of
    the endpoints with `lookups` only, each within its `max_calls`; fewer than two of them raises
    RuntimeError, because a negative answer needs a second endpoint. `offline=True` forbids the
    network and raises LookupError if any address is not cached (a reproducible re-run).
    `probe=None` switches the code-presence probe off, leaving the two-call path for every
    address; the probe is also off for a chain without a canary (PROBE_CANARY or `canary`).
    Raises RuntimeError when the endpoints disagree on more than MAX_DISAGREEMENT_SHARE of the
    addresses confirmed in this call, when two probes contradict each other on more than that
    share of the addresses one of them called empty, and when the audit of the probe fails (see
    `audit_probe`); a slice whose audit failed is not cached.
    """
    cache_path = Path(cache_path) if cache_path else CACHE_DIR / f"{chain}.json"
    cache, lookups = load_cache(cache_path)
    want = list(dict.fromkeys(a.lower() for a in addresses))
    missing = [a for a in want if a not in cache]
    stats = {"requested": len(want), "from_cache": len(want) - len(missing), "asked": 0,
             CONTRACT: 0, EOA_ACTIVE: 0, EOA_INACTIVE: 0, "unresolved_no_answer": 0,
             "unresolved_unconfirmed": 0, "confirmed_by_two": 0, "disagreements": {},
             "contract_by_probe": 0, "empty_by_two_probes": 0, "probe_unanswered": 0,
             "probe_other": 0, "probe_empty_unconfirmed": 0, "probe_empty_contradicted": 0,
             "audit": {"sampled": 0, "checked": 0, "contradicted": 0, "unanswered": 0},
             "cache": str(cache_path)}
    if missing and offline:
        raise LookupError(f"{len(missing)} of {len(want)} addresses are not in {cache_path} "
                          f"and the run is offline")
    if missing:
        if endpoints is None:
            if chain in ENDPOINT_TABLE:
                endpoints = ENDPOINT_TABLE[chain]
            else:
                from src.token_meta import rpc_chain_for
                endpoints = rpc_chain_for(chain)
        table = [e if isinstance(e, Endpoint) else Endpoint(e) for e in endpoints]
        good = set(verify([e.url for e in table], chain))
        table = [e for e in table if e.url in good]
        asked = [e for e in table if e.lookups]
        if len(asked) < 2:
            raise RuntimeError(f"{chain}: {len(asked)} endpoint(s) left for code and nonce "
                               f"lookups; two are needed to confirm an empty answer")
        endpoints, weights = [e.url for e in asked], [e.weight for e in asked]
        limits = {e.url: e.max_calls for e in asked if e.max_calls is not None}
        ask = limited(ask, 2, limits, pause)                     # code and nonce: two calls
        ask_nonce = limited(ask_nonce, 1, limits, pause)
        probe_urls = [e.url for e in table if e.probe]
        canary = canary or PROBE_CANARY.get(chain)
        if probe is not None and canary and probe_urls:
            probe_fn = lambda addrs, url: probe(addrs, url, canary=canary)      # noqa: E731
        else:
            probe_fn = None
        stats["endpoints"] = list(endpoints)
        stats["batch_limits"] = dict(limits)
        stats["probe_endpoints"] = probe_urls if probe_fn else []
        t0 = time.time()
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for i in range(0, len(missing), slice_size):
            todo = missing[i:i + slice_size]
            part: dict[str, str | None] = {}
            if probe_fn is not None:
                contracts, empties, counts = probe_pass(todo, probe_urls, probe_fn, probe_batch,
                                                        pause)
                audit = audit_probe(contracts, endpoints, ask, batch, pause)    # raises: no cache
                part.update({a: CONTRACT for a in contracts})
                by_nonce, nstats = fetch_status(empties, endpoints, ask_nonce, nonce_batch, pause,
                                                FINAL_FROM_NONCE, weights)
                part.update(by_nonce)
                _merge_stats(stats, nstats)
                _merge_stats(stats, {"asked": len(contracts), CONTRACT: len(contracts),
                                     "contract_by_probe": len(contracts),
                                     "empty_by_two_probes": len(empties), "audit": audit,
                                     **counts})
                todo = [a for a in todo if a not in part]
            rest, pstats = fetch_status(todo, endpoints, ask, batch, pause, weights=weights)
            part.update(rest)
            cache.update({a: k for a, k in part.items() if k is not None})
            _merge_stats(stats, pstats)
            entry = {"utc_start": started,
                     "utc_end": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "addresses": min(i + slice_size, len(missing)),
                     "probe": probe_fn is not None}
            save_cache(cache_path, chain, cache, lookups + [entry])
            log(f"account status {chain}: {entry['addresses']:,}/{len(missing):,} asked, "
                f"{stats['unresolved_no_answer'] + stats['unresolved_unconfirmed']:,} unresolved, "
                f"{time.time() - t0:.0f}s")
        disagree = sum(stats["disagreements"].values())
        if stats["confirmed_by_two"] and disagree / stats["confirmed_by_two"] > MAX_DISAGREEMENT_SHARE:
            raise RuntimeError(
                f"endpoints disagree on {disagree} of {stats['confirmed_by_two']} confirmed "
                f"addresses (> {MAX_DISAGREEMENT_SHARE}); an endpoint is unreliable: "
                f"{stats['disagreements']}")
        contradicted = stats["probe_empty_contradicted"]
        twice = stats["empty_by_two_probes"] + contradicted
        if twice and contradicted / twice > MAX_DISAGREEMENT_SHARE:
            raise RuntimeError(
                f"two probes contradict each other on {contradicted} of {twice} addresses one of "
                f"them called empty (> {MAX_DISAGREEMENT_SHARE}); an endpoint is unreliable")
    return {a: cache.get(a) for a in want}, stats


def coverage(status: dict) -> float:
    """Share of addresses with a kind. An empty request has coverage 1.0 (nothing was missed)."""
    if not status:
        return 1.0
    return sum(1 for k in status.values() if k is not None) / len(status)
