"""Trusted recipients of the earlier Arbitrum One USDT implementation (post hoc).

Purpose: the implementation that the Arbitrum One USDT proxy ran before its second logged upgrade
(`results/upgrade_history_targets.json`; source read by both readers of N4) keeps a list
`isTrusted`. For a recipient on that list, `transferFrom` moves an owner's tokens for any caller
that is not blocked, without an allowance, and `allowance` reports the largest value for a spender
on it. Only the owner of the token adds or removes an address, and each change logs
`NewPrivilegedContract(address)` or `RemovedPrivilegedContract(address)`. This script lists those
events, so that the paper can say whether the path that bypasses the allowance was ever open.

Sources: one HyperSync log query (one client) for the two events of the proxy over the window of
record; public JSON-RPC (`round5_checks.ENDPOINTS`) for the code of the implementation and for
`isTrusted(address)` of every address the events name, at the last block that implementation was
in force. In the source both readers read, only the two owner-only functions write the list, and
each logs its event.

Checks (any failure raises; nothing is written): the upgrade record is of the window of the E16
registry result of record; the implementation in force is the one named below; its code at the last
block of its period has the hash of the upgrade record and holds both event topics (so a query for
them can find the events it logs); every event lies in the window; an address read as trusted at
the last block was added by an event, and an address added and not removed is read as trusted when
its state is served.

Output: `results/usdt_trusted_list.json`: the events, the addresses added and removed by the end of
the implementation's period, the state read, and a manifest. Usage:
usdt_trusted_list.py [--results-dir DIR]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parents[1]
for p in (str(HERE), str(REPO / "analysis")):
    if p not in sys.path:
        sys.path.insert(0, p)

import round5_checks as r5  # noqa: E402
import upgrade_history as uh  # noqa: E402

CHAIN = "arbitrum-one"
TOKEN = "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9"
IMPLEMENTATION = "0xf31e1ae27e7cd057c1d6795a5a083e0453d39b50"
OUT = "usdt_trusted_list.json"
ADDED, REMOVED = "NewPrivilegedContract(address)", "RemovedPrivilegedContract(address)"
IS_TRUSTED = "isTrusted(address)"


class TrustedListError(RuntimeError):
    pass


def period_of(targets: dict) -> tuple[int, int, int]:
    """(first block, last block, last block of the window) of IMPLEMENTATION at TOKEN."""
    c = targets["chains"][CHAIN]
    seq = c["contracts"][TOKEN]["sequence"]
    hits = [s for s in seq if s["implementation"] == IMPLEMENTATION]
    if len(hits) != 1:
        raise TrustedListError(f"{IMPLEMENTATION} is in force {len(hits)} times at {TOKEN}")
    return int(hits[0]["from"]), int(hits[0]["to"]), int(c["window_last_block"])


def list_changes(rows: list[dict], topics: dict[str, str], last: int) -> list[dict]:
    """Events in block order, each with the address it names (topic 1)."""
    name_of = {v: k for k, v in topics.items()}
    out = []
    for r in sorted(rows, key=lambda r: (r["block_number"], r["log_index"])):
        if r["address"].lower() != TOKEN or r["topic0"] not in name_of:
            raise TrustedListError(f"unexpected log {r}")
        if r["block_number"] > last:
            raise TrustedListError(f"event after the window: {r['block_number']}")
        out.append({"event": name_of[r["topic0"]], "block": r["block_number"],
                    "log_index": r["log_index"], "transaction": r["transaction_hash"],
                    "address": uh.word_address(r["topic1"])})
    return out


def trusted_at(changes: list[dict], block: int) -> list[str]:
    """Addresses on the list after every event at or before `block`."""
    on: dict[str, bool] = {}
    for e in changes:
        if e["block"] <= block:
            on[e["address"]] = e["event"] == ADDED
    return sorted(a for a, v in on.items() if v)


def state_calls(addresses: list[str], block: int) -> list[dict]:
    sel = r5.keccak(IS_TRUSTED.encode())[:10]
    return [{"jsonrpc": "2.0", "id": a, "method": "eth_call",
             "params": [{"to": TOKEN, "data": sel + a[2:].rjust(64, "0")}, hex(block)]}
            for a in addresses]


def check_code(got: dict, topics: dict[str, str], unit: dict) -> int:
    """Size of the implementation's code, after checking its hash and that it holds both topics."""
    code = got.get("code")
    if not uh.has_code(code):
        raise TrustedListError(f"no code served for {IMPLEMENTATION}")
    if r5.keccak(bytes.fromhex(code[2:])) != unit["code_keccak"]:
        raise TrustedListError(f"code of {IMPLEMENTATION} differs from the upgrade record")
    for name, t in topics.items():
        if t[2:].lower() not in code[2:].lower():
            raise TrustedListError(f"code of {IMPLEMENTATION} does not hold the topic of {name}")
    return (len(code) - 2) // 2


def read_flags(got: dict, addresses: list[str]) -> dict[str, str]:
    out = {}
    for a in addresses:
        w = got.get(a)
        if w is None:
            out[a] = "state not served"
        elif int(w, 16) == 1:
            out[a] = "trusted"
        elif int(w, 16) == 0:
            out[a] = "not trusted"
        else:
            raise TrustedListError(f"isTrusted({a}) returned {w}")
    return out


def build(results_dir: Path, call, client=None) -> dict:
    targets = json.loads((results_dir / uh.OUT).read_text())
    first, end, last = period_of(targets)
    reg = targets["chains"][CHAIN]["registry_file"]
    if int(json.loads((results_dir / reg).read_text())["window"][1]) != last:
        raise TrustedListError("upgrade record and E16 registry result disagree on the window")
    topics = {n: r5.keccak(n.encode()) for n in (ADDED, REMOVED)}
    units = [u for u in targets["units"] if u["address"].lower() == IMPLEMENTATION]
    if len(units) != 1:
        raise TrustedListError(f"{IMPLEMENTATION} is {len(units)} units of the upgrade record")
    code_call = [{"jsonrpc": "2.0", "id": "code", "method": "eth_getCode",
                  "params": [IMPLEMENTATION, hex(end)]}]
    code_bytes = check_code(uh.read_state(CHAIN, code_call, call), topics, units[0])
    rows = uh.fetch_logs(CHAIN, [TOKEN], last, topics, client=client)
    changes = list_changes(rows, topics, last)
    named = sorted({e["address"] for e in changes})
    on_at_end = trusted_at(changes, end)
    flags = read_flags(uh.read_state(CHAIN, state_calls(named, end), call), named) if named else {}
    for a, f in flags.items():
        if f == "trusted" and a not in on_at_end:
            raise TrustedListError(f"{a} is trusted at {end} without an event that adds it")
        if f == "not trusted" and a in on_at_end:
            raise TrustedListError(f"{a} was added and not removed but is not trusted at {end}")
    in_period = [e for e in changes if first <= e["block"] <= end]
    return {"what": "trusted-recipient list of the earlier Arbitrum One USDT implementation "
                    "(post hoc)",
            "chain": CHAIN, "token": TOKEN, "implementation": IMPLEMENTATION,
            "in_force": [first, end], "window_last_block": last,
            "code_check": {"block": end, "code_bytes": code_bytes,
                           "code_keccak": units[0]["code_keccak"],
                           "topics": topics, "holds_both_topics": True},
            "events": changes,
            "summary": {"events": len(changes),
                        "added": sum(1 for e in changes if e["event"] == ADDED),
                        "removed": sum(1 for e in changes if e["event"] == REMOVED),
                        "events_in_force": len(in_period),
                        "addresses_named": len(named),
                        "trusted_at_end_of_period": len(on_at_end)},
            "trusted_at_end_of_period": on_at_end,
            "state_at_end_of_period": flags}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    a = ap.parse_args(argv)
    import account_status as acct
    results_dir = Path(a.results_dir)
    t0 = time.time()
    body = build(results_dir, acct._default_call)
    reg = json.loads((results_dir / uh.OUT).read_text())["chains"][CHAIN]["registry_file"]
    result = {**body, "manifest": {
        "code_sha256": {p: uh.sha256_file(HERE / p) for p in
                        ("usdt_trusted_list.py", "upgrade_history.py", "round5_checks.py")},
        "inputs_sha256": {f: uh.sha256_file(results_dir / f) for f in (uh.OUT, reg)},
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
        "seconds": round(time.time() - t0, 1)}
    (results_dir / OUT).write_text(json.dumps(result, indent=1) + "\n")
    print(json.dumps(body["summary"], indent=1))
    print(f"-> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
