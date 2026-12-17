"""Implementations that the upgraded registry tokens ran before the code that E16 read (post hoc).

Purpose: E16 part 5 read the code of each registry token current at the last block of its window
(`results/e16_reading_*.json`) and reported, without reading it, the code that preceded the logged
upgrades. This script lists every implementation that such a token ran at some block of the
window, so that the earlier ones can be read against the same checklist (added after
all results were known).

Sources, per chain:
  (1) one HyperSync log query (one client) over the window: `Upgraded(address)`,
      `BeaconUpgraded(address)` and `AdminChanged(address,address)` of the registry tokens that
      E16 found upgraded, and `Upgraded(address)` of each beacon behind a registry token. The
      named implementation is topic 1 (indexed) or the first data word (not indexed);
  (2) for each such token and beacon, the implementation in force before its first upgrade event,
      when the contract already had code at the block before: the proxy slot of record
      (EIP-1967 or the zos key) or the beacon's `implementation()` at that block. This is code set
      at deployment without an event;
  (3) for each unit to read, its code at the last block it was in force.

Checks (any failure raises; nothing is written): the token events reproduce the counts and blocks
of `results/e16_registry_<chain>_*.json` exactly; the last implementation of each sequence is the
implementation of record at the end of the window (the E16 slots, or the beacon implementation of
`results/e16_reading_targets.json`); where a block holds one upgrade event of a contract and its
state is served, the slot at that block equals the named implementation; every unit has code.

Output: `results/upgrade_history_targets.json`: per contract the sequence of implementations with
the blocks each was in force, and `units`, the implementations not read in E16 (same fields as
`e16_reading_targets.json`, plus `in_force` and `code_keccak`). Network: HyperSync (one query per
chain) and public JSON-RPC (`round5_checks.ENDPOINTS`, historical state). Usage:
upgrade_history.py [--results-dir DIR]
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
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

CHAINS = ("arbitrum-one", "optimism", "base")
OUT = "upgrade_history_targets.json"
UPGRADE_NAMES = ("Upgraded(address)", "BeaconUpgraded(address)")
EVENT_NAMES = UPGRADE_NAMES + ("AdminChanged(address,address)",)
IMPLEMENTATION_SELECTOR = "0x5c60da1b"
ZOS_KEY = b"org.zeppelinos.proxy.implementation"


class HistoryError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def of_record(results_dir: Path, pattern: str) -> Path:
    """The one result file of record matching `pattern` (no development or validation file)."""
    files = [f for f in sorted(results_dir.glob(pattern))
             if "_DEV" not in f.name and "VALIDATION" not in f.name]
    if len(files) != 1:
        raise HistoryError(f"expected one file for {pattern}, found {len(files)}")
    return files[0]


def word_address(word: str) -> str:
    """The address in a 32-byte word whose 12 high bytes are zero. Pure."""
    h = (word or "").lower().removeprefix("0x")
    if len(h) < 64:
        raise HistoryError(f"short word {word!r}")
    h = h[:64]
    if h[:24] != "0" * 24 or int(h, 16) == 0:
        raise HistoryError(f"not an address word: {word!r}")
    return "0x" + h[24:]


def named_implementation(log: dict) -> str:
    """The implementation that one upgrade log names: topic 1 when indexed, else the first data
    word. Pure."""
    t1 = log.get("topic1") or ""
    if t1 and t1 != "0x":
        return word_address(t1)
    return word_address(log.get("data") or "")


def slot_kind(slots: dict) -> str:
    """Which slot of record holds the implementation of a token: eip1967, zos or beacon. Pure."""
    if slots.get("eip1967_implementation"):
        return "eip1967"
    if slots.get("zos_implementation"):
        return "zos"
    if slots.get("eip1967_beacon"):
        return "beacon"
    return "not a proxy"


def slot_of(kind: str) -> str:
    if kind == "eip1967":
        return r5.SLOTS["eip1967_implementation"]
    if kind == "zos":
        return r5.keccak(ZOS_KEY)
    raise HistoryError(f"no implementation slot for {kind}")


def summarise(rows: list[dict], contracts: list[str], topics: dict[str, str]) -> dict:
    """Per contract and event name: count and sorted blocks (as in E16). Pure."""
    by_topic = {v: k for k, v in topics.items()}
    out = {c: {n: {"count": 0, "blocks": []} for n in topics} for c in contracts}
    for r in rows:
        c, t = r["address"], r["topic0"]
        if c not in out or t not in by_topic:
            raise HistoryError(f"log of {c} with topic {t} was not selected")
        out[c][by_topic[t]]["count"] += 1
        out[c][by_topic[t]]["blocks"].append(int(r["block_number"]))
    for c in out.values():
        for e in c.values():
            e["blocks"].sort()
    return out


def check_against_e16(summary: dict, e16_upgrades: dict, tokens: list[str]) -> None:
    """The token events of this query equal those of record in E16, name by name. Pure."""
    for t in tokens:
        if t not in e16_upgrades:
            raise HistoryError(f"{t} is not in the E16 upgrade logs")
        for name in EVENT_NAMES:
            mine, theirs = summary[t][name], e16_upgrades[t][name]
            if mine["count"] != theirs["count"] or mine["blocks"] != theirs["blocks"]:
                raise HistoryError(f"{t} {name}: {mine} differs from E16 {theirs}")


def upgrade_events(rows: list[dict], contract: str, topics: dict[str, str]) -> list[dict]:
    """The upgrade events of one contract in chain order, each with the implementation it names.
    Pure."""
    up = {topics[n] for n in UPGRADE_NAMES}
    ev = [r for r in rows if r["address"] == contract and r["topic0"] in up]
    ev.sort(key=lambda r: (int(r["block_number"]), int(r.get("log_index", 0))))
    return [{"block": int(r["block_number"]), "log_index": int(r.get("log_index", 0)),
             "transaction": r.get("transaction_hash", ""),
             "implementation": named_implementation(r)} for r in ev]


def sequence(before: str | None, first_block: int, events: list[dict], last: int) -> list[dict]:
    """The implementations of one contract in force over the window: `before` (in force up to the
    block before the first event, if any), then each named implementation from its event's block
    to the block before the next event in another block, the last to `last`. Consecutive entries
    with the same implementation are merged. Pure."""
    if not events:
        raise HistoryError("a sequence needs at least one event")
    seq: list[dict] = []
    if before:
        seq.append({"implementation": before, "from": None, "to": first_block - 1,
                    "named_by": "slot before the first event (set without an event)"})
    by_block: dict[int, str] = {}
    for e in events:                       # the last event of a block wins
        by_block[e["block"]] = e["implementation"]
    blocks = sorted(by_block)
    for i, b in enumerate(blocks):
        to = blocks[i + 1] - 1 if i + 1 < len(blocks) else last
        impl = by_block[b]
        if seq and seq[-1]["implementation"] == impl:
            seq[-1]["to"] = to
            continue
        seq.append({"implementation": impl, "from": b, "to": to, "named_by": f"event at block {b}"})
    return seq


def units_to_read(chain: str, sequences: dict, read: set[tuple[str, str]], blockscout: str) -> list[dict]:
    """Implementations of the sequences not read in E16, keyed by address. Pure."""
    out: dict[str, dict] = {}
    for contract, s in sorted(sequences.items()):
        for e in s["sequence"]:
            a = e["implementation"]
            if (chain, a) in read:
                continue
            u = out.setdefault(a, {"chain": chain, "address": a, "tokens": [], "via": [],
                                   "in_force": [], "blockscout": blockscout})
            for t in s["tokens"]:
                if t not in u["tokens"]:
                    u["tokens"].append(t)
            if s["via"] not in u["via"]:
                u["via"].append(s["via"])
            u["in_force"].append({"contract": contract, "from": e["from"], "to": e["to"],
                                  "named_by": e["named_by"]})
    return [out[a] for a in sorted(out)]


# ---------------------------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------------------------
def fetch_logs(chain: str, addresses: list[str], last: int, topics: dict[str, str], client=None) -> list[dict]:
    from hypersync import FieldSelection, LogField, LogSelection, Query, StreamConfig
    import two_sided as ts
    if client is None:
        from src.fetch_hypersync_tx import make_client
        client = make_client(chain)
    sel = [LogSelection(address=addresses, topics=[list(topics.values())])]
    fs = FieldSelection(log=[LogField.BLOCK_NUMBER, LogField.LOG_INDEX, LogField.ADDRESS,
                             LogField.TOPIC0, LogField.TOPIC1, LogField.DATA,
                             LogField.TRANSACTION_HASH])

    async def collect():
        rows, cursor = [], 0
        while cursor <= last:
            q = Query(from_block=cursor, to_block=last + 1, logs=sel, field_selection=fs)
            res = await client.collect_arrow(q, StreamConfig())
            g = getattr(res.data, "logs", None)
            if g is not None and g.num_rows:
                rows.extend(g.to_pylist())
            nxt = res.next_block
            if nxt is None or nxt <= cursor:
                raise HistoryError(f"no forward progress at block {cursor} (next {nxt})")
            cursor = nxt
        return rows
    raw = asyncio.run(collect())
    return [{"block_number": int(r["block_number"]), "log_index": int(r["log_index"]),
             "address": ts.hexstr(r["address"]), "topic0": ts.hexstr(r["topic0"]),
             "topic1": ts.hexstr(r.get("topic1")), "data": ts.hexstr(r.get("data")),
             "transaction_hash": ts.hexstr(r.get("transaction_hash"))} for r in raw]


def read_state(chain: str, calls: list[dict], call) -> dict:
    """{id: result} for the calls answered; unanswered calls are absent."""
    return r5.ask(calls, r5.ENDPOINTS[chain], call) if calls else {}


def has_code(word: str | None) -> bool:
    return bool(word) and word not in ("0x", "0x0")


def chain_history(chain: str, results_dir: Path, beacons: dict, read: set, call, client=None) -> dict:
    reg = json.loads(of_record(results_dir, f"e16_registry_{chain}_w*.json").read_text())
    if reg.get("run_status") != "of record":
        raise HistoryError(f"{chain}: E16 registry result is not of record")
    last = int(reg["window"][1])
    slots = reg["slots"]["contracts"]
    e16_up = reg["upgrades"]["by_contract"]
    topics = {n: r5.keccak(n.encode()) for n in EVENT_NAMES}
    tokens = sorted(t for t, v in e16_up.items()
                    if any(v[n]["count"] for n in UPGRADE_NAMES))
    beacon_of = {t: s["eip1967_beacon"] for t, s in slots.items()
                 if slot_kind(s) == "beacon"}
    impl_of_beacon = beacons.get(chain, {}).get("implementation_of_beacon", {})
    if set(beacon_of.values()) != set(impl_of_beacon):
        raise HistoryError(f"{chain}: beacons of the slots differ from the reading targets")
    bea = sorted(set(beacon_of.values()))
    rows = fetch_logs(chain, tokens + bea, last, topics, client=client) if tokens + bea else []
    summary = summarise(rows, tokens + bea, topics)
    check_against_e16(summary, e16_up, tokens)

    contracts: dict[str, dict] = {}
    for t in tokens:
        kind = slot_kind(slots[t])
        if kind not in ("eip1967", "zos"):
            raise HistoryError(f"{chain} {t}: upgraded token of kind {kind}")
        contracts[t] = {"kind": "token", "via": kind, "tokens": [t],
                        "events": upgrade_events(rows, t, topics),
                        "at_end": slots[t][f"{kind}_implementation"]}
    for b in bea:
        contracts[b] = {"kind": "beacon", "via": "beacon " + b,
                        "tokens": sorted(t for t, x in beacon_of.items() if x == b),
                        "events": upgrade_events(rows, b, {"Upgraded(address)": topics["Upgraded(address)"],
                                                           "BeaconUpgraded(address)": topics["BeaconUpgraded(address)"]}),
                        "at_end": impl_of_beacon[b]}

    # (2) the implementation in force before the first event, and the slot at each event block
    calls = []
    for c, d in contracts.items():
        if not d["events"]:
            continue
        b0 = d["events"][0]["block"]
        calls.append({"jsonrpc": "2.0", "id": f"{c}|code_before", "method": "eth_getCode",
                      "params": [c, hex(b0 - 1)]})
        if d["kind"] == "token":
            calls.append({"jsonrpc": "2.0", "id": f"{c}|slot_before", "method": "eth_getStorageAt",
                          "params": [c, slot_of(d["via"]), hex(b0 - 1)]})
            for e in d["events"]:
                calls.append({"jsonrpc": "2.0", "id": f"{c}|slot_at|{e['block']}",
                              "method": "eth_getStorageAt",
                              "params": [c, slot_of(d["via"]), hex(e["block"])]})
        else:
            calls.append({"jsonrpc": "2.0", "id": f"{c}|slot_before", "method": "eth_call",
                          "params": [{"to": c, "data": IMPLEMENTATION_SELECTOR}, hex(b0 - 1)]})
            for e in d["events"]:
                calls.append({"jsonrpc": "2.0", "id": f"{c}|slot_at|{e['block']}", "method": "eth_call",
                              "params": [{"to": c, "data": IMPLEMENTATION_SELECTOR}, hex(e["block"])]})
    got = read_state(chain, calls, call)

    sequences: dict[str, dict] = {}
    for c, d in contracts.items():
        checks = []
        if not d["events"]:
            sequences[c] = {**{k: d[k] for k in ("kind", "via", "tokens")}, "events": [],
                            "sequence": [{"implementation": d["at_end"], "from": None, "to": last,
                                          "named_by": "no upgrade event in the window"}],
                            "before_first_event": "no event", "checks": checks}
            continue
        b0 = d["events"][0]["block"]
        code_before = got.get(f"{c}|code_before")
        if code_before is None:
            before_state, before = "state not served", None
        elif not has_code(code_before):
            before_state, before = "no code (first event at deployment)", None
        else:
            w = got.get(f"{c}|slot_before")
            if w is None:
                raise HistoryError(f"{chain} {c}: code before the first event but no slot answer")
            before = r5.slot_address(w) if d["kind"] == "token" else word_address(w)
            before_state = "code, implementation set without an event" if before else "code, empty slot"
        seq = sequence(before, b0, d["events"], last)
        if seq[-1]["implementation"] != d["at_end"]:
            raise HistoryError(f"{chain} {c}: last implementation {seq[-1]['implementation']} "
                               f"is not that of record {d['at_end']}")
        per_block: dict[int, int] = {}
        for e in d["events"]:
            per_block[e["block"]] = per_block.get(e["block"], 0) + 1
        for e in d["events"]:
            w = got.get(f"{c}|slot_at|{e['block']}")
            if per_block[e["block"]] != 1:
                checks.append({"block": e["block"], "slot": "several events in the block"})
            elif w is None:
                checks.append({"block": e["block"], "slot": "state not served"})
            else:
                a = r5.slot_address(w) if d["kind"] == "token" else word_address(w)
                if a != e["implementation"]:
                    raise HistoryError(f"{chain} {c}: slot at {e['block']} is {a}, event names "
                                       f"{e['implementation']}")
                checks.append({"block": e["block"], "slot": "equals the named implementation"})
        admin = sorted((int(r["block_number"]), int(r["log_index"]), r["transaction_hash"])
                       for r in rows if r["address"] == c
                       and r["topic0"] == topics["AdminChanged(address,address)"])
        first_tx = next((r["transaction_hash"] for r in rows if r["address"] == c
                         and int(r["block_number"]) == b0
                         and int(r["log_index"]) == d["events"][0]["log_index"]), "")
        sequences[c] = {**{k: d[k] for k in ("kind", "via", "tokens")}, "events": d["events"],
                        "sequence": seq, "before_first_event": before_state, "checks": checks,
                        "first_event_with_first_admin_change": bool(admin) and admin[0][2] == first_tx}

    import round5_reading_targets as rt
    units = units_to_read(chain, sequences, read, rt.BLOCKSCOUT[chain])
    calls = [{"jsonrpc": "2.0", "id": f"{u['address']}|code", "method": "eth_getCode",
              "params": [u["address"], hex(max(f["to"] for f in u["in_force"]))]} for u in units]
    got = read_state(chain, calls, call)
    for u in units:
        code = got.get(f"{u['address']}|code")
        if code is None:
            raise HistoryError(f"{chain} {u['address']}: code not served")
        if not has_code(code):
            raise HistoryError(f"{chain} {u['address']}: no code at the last block in force")
        u["code_keccak"] = r5.keccak(bytes.fromhex(code[2:]))
        u["code_bytes"] = (len(code) - 2) // 2
    return {"window_last_block": last, "registry_file": of_record(results_dir, f"e16_registry_{chain}_w*.json").name,
            "events": summary, "contracts": sequences, "units": units}


def build(results_dir: Path, call, client_for=None) -> dict:
    targets = json.loads((results_dir / "e16_reading_targets.json").read_text())
    read = {(u["chain"], u["address"].lower()) for u in targets["units"]}
    chains = {}
    for chain in CHAINS:
        client = client_for(chain) if client_for else None
        chains[chain] = chain_history(chain, results_dir, targets["beacons"], read, call, client)
    units = [u for c in CHAINS for u in chains[c]["units"]]
    summary = {c: {"upgraded_tokens": sum(1 for s in chains[c]["contracts"].values() if s["kind"] == "token"),
                   "beacons": sum(1 for s in chains[c]["contracts"].values() if s["kind"] == "beacon"),
                   "beacon_upgrade_events": sum(len(s["events"]) for s in chains[c]["contracts"].values()
                                                if s["kind"] == "beacon"),
                   "set_without_event": sum(1 for s in chains[c]["contracts"].values()
                                            if s["before_first_event"].startswith("code, implementation")),
                   "before_first_event_not_served": sum(1 for s in chains[c]["contracts"].values()
                                                        if s["before_first_event"] == "state not served"),
                   "implementations": sum(len(s["sequence"]) for s in chains[c]["contracts"].values()),
                   "units_to_read": len(chains[c]["units"])} for c in CHAINS}
    return {"what": "implementations run by upgraded registry tokens before the code read in E16 "
                    "(post hoc)",
            "chains": chains, "summary": summary, "units": units, "count": len(units)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    a = ap.parse_args(argv)
    import account_status as acct
    results_dir = Path(a.results_dir)
    t0 = time.time()
    body = build(results_dir, acct._default_call)
    inputs = [of_record(results_dir, f"e16_registry_{c}_w*.json") for c in CHAINS]
    inputs.append(results_dir / "e16_reading_targets.json")
    result = {**body, "manifest": {
        "code_sha256": {p: sha256_file(HERE / p) for p in
                        ("upgrade_history.py", "round5_checks.py", "round5_reading_targets.py")},
        "inputs_sha256": {f.name: sha256_file(f) for f in inputs},
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
        "seconds": round(time.time() - t0, 1)}
    (results_dir / OUT).write_text(json.dumps(result, indent=1) + "\n")
    print(json.dumps(body["summary"], indent=1))
    print(f"{body['count']} units to read -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
