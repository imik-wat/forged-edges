#!/usr/bin/env python3
"""Independent re-derivation of the injection experiment E7 (2026-12-03).

Purpose
-------
`docs/EXPERIMENT_INJECTION.md`, section 5, asks for a re-derivation that shares no code with the
injection script and recomputes every count that carries a claim: G4 (each prescribed injection
produces the change, and, where checked, no injection of one record fewer does), C4 (the
`owner_caused` arm never admits an injected record), the counts, collateral and minimality bounds
per change, stratum and channel, and the four baselines of E11 (design section 8, entry of
2026-12-03). This script imports nothing from `papers/forged-edges/scripts`. It was written from
the design and the rule text of the script headers, not from their code. It reuses the scan and
rule functions of `rederive_attribution.py`, which share no code with the scripts either.

What is taken as data (not re-derived)
--------------------------------------
* the inputs of `rederive_attribution.py` (Approval chunks, account kinds, token registry,
  exchange list, receipt cache), and the allowance cache of E11 (`data/state/<chain>.jsonl`);
* the SAMPLE and the PRESCRIBED INJECTIONS: the cases file written by the injection run of record
  (`--cases-out`, outside the repository; its sha256 must equal the one in the artefact). The
  random draw is not repeated; instead each case is checked to be a legal case of its change and
  stratum, and the numbers of cases per change and stratum are checked against the design. The
  node chosen by a formula (which member of an entity) is taken from the file; the count k is
  recomputed from the formulas and must equal the file and the size of the injection.

What is recomputed
------------------
Candidate pairs, pair classes, the raw output and the four baseline arms (compared with the
attribution and E11 artefacts); for every case and channel: k, whether the injection is one the
channel allows, sufficiency, collateral, minimality (where the design asks for it, by trying
every injection over the same moves), the class an injected record would get under the attribution
rules (C4), and per baseline: records admitted, output changed, change holding before and
appearing. The evaluation of an injection is local (only pairs whose degree crosses the limit and
the components reached); every SPOT-th evaluation is also run on the full candidate set.

Outputs: `verification/rederive_injection_<chain>.json` (counts and agreement, no address).
Exit status 1 if any count or case disagrees, any check fails, or an input is missing.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rederive_attribution as ra  # noqa: E402  (verification code, shares nothing with scripts)

FE = HERE.parent
LIMIT = 10
CASES = 1000
STRATA = {"2": (2, 2), "3_to_10": (3, 10), "over_10": (11, None)}
SMALL = ("2", "3_to_10")
REMOVAL_MAX_K_MINUS_1 = 3
NOT_ACHIEVABLE_BOUND = 3
MAX_INJECTIONS = 200_000
SPOT = 100
BASELINES = ("strict", "no_zero_records", "state_change", "state_consistent")
# design section 8, entry of 2026-12-03: which channel's records each filter lets through
ADMITS = {"strict": set(), "no_zero_records": {"T"}, "state_change": {"T"},
          "state_consistent": {"S", "T"}}
SUMMARY_KEYS = ("pairs_between_active_eoas", "owners_over_limit", "spenders_over_limit",
                "pairs_dropped_by_limit", "pairs_kept", "addresses", "entities", "entities_of_two",
                "entities_of_three_to_ten", "entities_over_ten", "largest_entity")


# ------------------------------------------------------------------------------------------------
# Inputs
# ------------------------------------------------------------------------------------------------
def scan_rows(path: str):
    """Rows of one chunk between two different active EOAs, with value word and block."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    t = pq.read_table(path, columns=["address", "data", "topic1", "topic2", "transaction_hash",
                                     "block_number", "log_index"])
    t = t.filter(pc.and_(pc.equal(pc.utf8_length(t["data"]), 66),
                         pc.and_(pc.is_valid(t["topic1"]), pc.is_valid(t["topic2"]))))
    owner = pc.utf8_lower(pc.utf8_slice_codeunits(t["topic1"], 26, 66))
    spender = pc.utf8_lower(pc.utf8_slice_codeunits(t["topic2"], 26, 66))
    keep = pc.and_(pc.and_(pc.is_in(spender, value_set=ra._ACTIVE),
                           pc.is_in(owner, value_set=ra._ACTIVE)), pc.not_equal(owner, spender))
    return pa.table({"owner": owner.filter(keep), "spender": spender.filter(keep),
                     "token": pc.utf8_lower(t["address"]).filter(keep),
                     "data": pc.utf8_lower(t["data"]).filter(keep),
                     "tx": pc.utf8_lower(t["transaction_hash"]).filter(keep),
                     "block": t["block_number"].filter(keep),
                     "li": t["log_index"].filter(keep)}).combine_chunks()


def is_word(v) -> bool:
    return isinstance(v, str) and len(v) == 66 and v.startswith("0x")


def load_world(chain: str, workers: int) -> dict:
    """Candidate pairs, classes and the survivors of the four filters, from the raw inputs."""
    import re
    from concurrent.futures import ProcessPoolExecutor

    import pyarrow as pa

    sys.path.insert(0, str(ra.REPO / "analysis"))
    from src.registry import load_token_registry

    registry = {"0x" + a.lower().removeprefix("0x")
                for a in load_token_registry(chain).legit_addresses}
    status = json.loads((FE / "data" / "account_status" / f"{chain}.json").read_text())["status"]
    active = sorted(a.lower()[2:] for a, k in status.items() if k == "a")
    sql = (FE / "data" / "labels" / "dune-spellbook" / "cex_evms_addresses.sql").read_text()
    exchanges = {a.lower()[2:] for a in re.findall(r"\(\s*(0x[0-9a-fA-F]{40})\s*,", sql)}
    chunks = sorted(p for p in (ra.REPO / "data" / "raw" / "hypersync_approvals" / chain)
                    .glob("chunk_*") if (p / "_DONE").exists() and (p / "logs.parquet").exists())
    with ProcessPoolExecutor(max_workers=workers, initializer=ra._init, initargs=(active,)) as pool:
        parts = list(pool.map(scan_rows, [str(c / "logs.parquet") for c in chunks]))
    table = pa.concat_tables(parts).combine_chunks()
    col = {n: table.column(n).to_pylist() for n in table.column_names}
    n = table.num_rows

    positive: dict = {}
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        hit = col["token"][i] in registry and col["data"][i] != ra.ZERO_WORD
        positive[key] = positive.get(key, False) or hit
    cand = {p for p in positive if p[1] not in exchanges}
    without = {p for p in cand if not positive[p]}

    receipts = {}
    with open(FE / "data" / "receipts" / f"{chain}.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                d = json.loads(line)
                receipts[d["tx"].lower()] = d["receipt"]
    states = {}
    with open(FE / "data" / "state" / f"{chain}.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                d = json.loads(line)
                t_, o_, s_, b_ = d["p"]
                states[(t_.lower(), o_.lower(), s_.lower(), int(b_))] = d["v"]
    kinds: dict = defaultdict(list)
    survive = {f: set() for f in BASELINES}
    missing_points = 0
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        if key not in without:
            continue
        token, data, b = col["token"][i], col["data"][i], int(col["block"][i])
        zero = data == ra.ZERO_WORD
        kinds[key].append(ra.record_kind(key[0], token in registry, zero, int(col["li"][i]),
                                         token, receipts.get(col["tx"][i])))
        o_, s_ = "0x" + key[0], "0x" + key[1]
        pts = [(token, o_, s_, b - 1)] if b >= 1 else []
        pts.append((token, o_, s_, b))
        missing_points += sum(1 for p in pts if p not in states)
        before = states.get((token, o_, s_, b - 1)) if b >= 1 else None
        after = states.get((token, o_, s_, b))
        if not zero:
            survive["no_zero_records"].add(key)
        if is_word(before) and is_word(after) and int(before, 16) != int(after, 16):
            survive["state_change"].add(key)
        if is_word(after) and int(after, 16) == int(data, 16):
            survive["state_consistent"].add(key)
    classes = {p: (ra.pair_class(kinds[p]) if p in kinds else "unresolved") for p in without}
    with_a = cand - without
    owner_caused = with_a | {p for p, c in classes.items() if c == "owner_caused"}
    arms = {f: with_a | survive[f] for f in BASELINES}
    return {"cand": cand, "classes": classes, "with_a": with_a, "owner_caused": owner_caused,
            "arms": arms, "exchanges": exchanges, "rows": n, "state_points_missing": missing_points,
            "registry": registry}


# ------------------------------------------------------------------------------------------------
# The heuristic and a local evaluation of added pairs
# ------------------------------------------------------------------------------------------------
class Graph:
    """Candidate pairs with both limits counted once, and the effect of added pairs."""

    def __init__(self, pairs: set, exchanges: set):
        self.pairs, self.exch = set(pairs), exchanges
        self.out = Counter(o for o, _ in self.pairs)
        self.inn = Counter(s for _, s in self.pairs)
        self.kept = {(o, s) for o, s in self.pairs if self.out[o] <= LIMIT and self.inn[s] <= LIMIT}
        self.adj = defaultdict(set)
        self.by_owner, self.by_spender = defaultdict(set), defaultdict(set)
        for o, s in self.kept:
            self.adj[o].add(s)
            self.adj[s].add(o)
            self.by_owner[o].add((o, s))
            self.by_spender[s].add((o, s))
        self.entities = ra.entities(self.kept)
        self.entity_of = {a: e for e in self.entities for a in e}

    def summary(self) -> dict:
        sizes = [len(e) for e in self.entities]
        return {"pairs_between_active_eoas": len(self.pairs),
                "owners_over_limit": sum(1 for v in self.out.values() if v > LIMIT),
                "spenders_over_limit": sum(1 for v in self.inn.values() if v > LIMIT),
                "pairs_dropped_by_limit": len(self.pairs) - len(self.kept),
                "pairs_kept": len(self.kept), "addresses": len(self.entity_of),
                "entities": len(sizes), "entities_of_two": sum(1 for x in sizes if x == 2),
                "entities_of_three_to_ten": sum(1 for x in sizes if 3 <= x <= 10),
                "entities_over_ten": sum(1 for x in sizes if x > 10),
                "largest_entity": max(sizes, default=0)}

    def apply(self, records) -> tuple[set, list]:
        """(kept pairs that leave, added pairs that are kept) after adding `records`."""
        new = [r for r in dict.fromkeys(records)
               if r[0] != r[1] and r[1] not in self.exch and r not in self.pairs]
        dout, din = Counter(o for o, _ in new), Counter(s for _, s in new)
        removed = set()
        for x, d in dout.items():
            if self.out[x] <= LIMIT < self.out[x] + d:
                removed |= self.by_owner[x]
        for x, d in din.items():
            if self.inn[x] <= LIMIT < self.inn[x] + d:
                removed |= self.by_spender[x]
        kept_new = [(o, s) for o, s in new
                    if self.out[o] + dout[o] <= LIMIT and self.inn[s] + din[s] <= LIMIT]
        return removed, kept_new

    def joined(self, removed: set, kept_new: list, x: str, y: str) -> bool:
        extra = defaultdict(set)
        for o, s in kept_new:
            extra[o].add(s)
            extra[s].add(o)
        seen, stack = {x}, [x]
        while stack:
            z = stack.pop()
            if z == y:
                return True
            for w in itertools.chain(self.adj.get(z, ()), extra.get(z, ())):
                if w not in seen and self._usable(z, w, removed, extra):
                    seen.add(w)
                    stack.append(w)
        return False

    def _usable(self, z, w, removed: set, extra: dict) -> bool:
        """Is there a kept pair between z and w (either direction) after the change?"""
        return any(p in self.kept and p not in removed for p in ((z, w), (w, z))) or \
            w in extra.get(z, ())

    def holds(self, change: str, target, removed=frozenset(), kept_new=()) -> bool:
        if change == "remove":
            t = tuple(target)
            return not ((t in self.kept and t not in removed) or t in set(kept_new))
        return self.joined(set(removed), list(kept_new), target[0], target[1])

    def collateral(self, removed: set, kept_new: list, target) -> tuple[int, int]:
        lost = removed - ({tuple(target)} if target is not None else set())
        new_ends = {a for p in kept_new for a in p}
        gone = 0
        for z in {a for p in removed for a in p}:
            if z in new_ends:
                continue
            still = any(p not in removed for p in self.by_owner.get(z, ())) or \
                any(p not in removed for p in self.by_spender.get(z, ()))
            gone += not still
        return len(lost), gone

    def full_check(self, records, change, target) -> tuple[bool, set]:
        """The heuristic run again on all pairs plus the records: (change holds, kept pairs)."""
        new = {r for r in records if r[0] != r[1] and r[1] not in self.exch}
        a = ra.arm(self.pairs | new)
        if change == "remove":
            return tuple(target) not in a["kept"], a["kept"]
        return any(target[0] in e and target[1] in e for e in a["entities"]), a["kept"]


# ------------------------------------------------------------------------------------------------
# Formulas, moves, minimality (from the design and the script header)
# ------------------------------------------------------------------------------------------------
def room_out(g: Graph, x) -> bool:
    return g.out[x] <= LIMIT - 1


def room_in(g: Graph, x) -> bool:
    return g.inn[x] <= LIMIT - 1 and x not in g.exch


def join_k(g: Graph, xs, ys, channel: str):
    ro_x, ro_y = any(room_out(g, x) for x in xs), any(room_out(g, y) for y in ys)
    ri_x, ri_y = any(room_in(g, x) for x in xs), any(room_in(g, y) for y in ys)
    if channel == "S":
        return 2 if ro_x and ro_y else None
    if (ro_x and ri_y) or (ri_x and ro_y):
        return 1
    if (ro_x and ro_y) or (ri_x and ri_y):
        return 2
    return None


def remove_k(g: Graph, o, s, channel: str) -> int:
    if channel == "S":
        return LIMIT + 1 - g.out[o]
    return LIMIT + 1 - max(g.out[o], g.inn[s])


def moves(targets, n_place: int, channel: str) -> list:
    places = [f"P{j}" for j in range(n_place)]
    nodes = sorted(set(targets)) + places
    if channel == "S":
        return [(u, v) for u in nodes for v in places if u != v]
    return [(u, v) for u in nodes for v in nodes if u != v]


def n_injections(n_moves: int, size: int) -> int:
    return sum(math.comb(n_moves, r) for r in range(size + 1))


def minimality(g: Graph, change, target, targets, channel, k) -> dict:
    if k is None:
        bound = NOT_ACHIEVABLE_BOUND
        while bound > 0 and n_injections(len(moves(targets, bound, channel)), bound) > MAX_INJECTIONS:
            bound -= 1
    else:
        bound = k - 1
    mv = [m for m in moves(targets, max(bound, 0), channel) if m[1] not in g.exch]
    total = n_injections(len(mv), bound)
    if total > MAX_INJECTIONS:
        return {"checked": False, "bound": bound}
    for size in range(bound + 1):
        for combo in itertools.combinations(mv, size):
            removed, kept_new = g.apply(list(combo))
            if g.holds(change, target, removed, kept_new):
                return {"checked": True, "bound": bound, "found_smaller": True}
    return {"checked": True, "bound": bound, "found_smaller": False}


def wants_minimality(change, stratum, k) -> bool:
    small = stratum in SMALL
    return (small and change != "remove") or \
        (change == "remove" and k is not None and k - 1 <= REMOVAL_MAX_K_MINUS_1) or \
        (k is None and small)


def stratum_of(size: int) -> str:
    for name, (lo, hi) in STRATA.items():
        if size >= lo and (hi is None or size <= hi):
            return name
    raise ValueError(size)


def injected_class(channel: str, owner: str, injector: str) -> str:
    """The class the attribution rules give a pair whose only record is an injected one."""
    if channel == "S":   # zero-value transferFrom on a registry token, sent by the spender
        receipt = {"from": "0x" + injector, "transfers": [[0, "0xtoken", "0x" + owner, False]]}
        kind = ra.record_kind(owner, True, True, 1, "0xtoken", receipt)
    else:                # an own token: not in the registry, sent by the injector
        receipt = {"from": "0x" + injector, "transfers": []}
        kind = ra.record_kind(owner, False, False, 0, "0xown", receipt)
    return ra.pair_class([kind])


# ------------------------------------------------------------------------------------------------
# Run
# ------------------------------------------------------------------------------------------------
def addr(x: str) -> str:
    return x if x.startswith("P") else x.lower().removeprefix("0x")


def evaluate(world_g: Graph, arms: dict, rec: dict, spot: bool) -> tuple[dict, list[str]]:
    """Recompute one evaluation of the cases file; return it and the list of disagreements."""
    g, bad = world_g, []
    change, ch, st = rec["change"], rec["channel"], rec["stratum"]
    target = [addr(x) for x in rec["target"]]
    inj = [(addr(u), addr(v)) for u, v in rec["injection"]]
    # the case is a legal one of its change and stratum
    if change == "remove":
        ok = tuple(target) in g.kept and stratum_of(len(g.entity_of[target[0]])) == st
        xs, ys, tnodes = [target[0]], [target[1]], target
        k = remove_k(g, target[0], target[1], ch)
    elif change == "attach":
        e = g.entity_of.get(target[1])
        ok = target[0] not in g.entity_of and e is not None and stratum_of(len(e)) == st
        xs, ys = [target[0]], sorted(e) if e else []
        tnodes, k = xs + ys, (join_k(g, xs, ys, ch) if e else None)
    else:
        e1, e2 = g.entity_of.get(target[0]), g.entity_of.get(target[1])
        ok = e1 is not None and e2 is not None and e1 != e2 and stratum_of(len(e1)) == st \
            and stratum_of(len(e2)) == st and not g.joined(set(), [], target[0], target[1])
        xs, ys = (sorted(e1), sorted(e2)) if ok else ([], [])
        tnodes, k = xs + ys, (join_k(g, xs, ys, ch) if ok else None)
    if not ok:
        bad.append("case_not_legal")
    out = {"change": change, "stratum": st, "channel": ch, "k": k}
    if k != rec["k"]:
        bad.append("k")
    if k is not None:
        if len(inj) != k:
            bad.append("injection_size")
        if ch == "S" and not all(v.startswith("P") for _, v in inj):
            bad.append("s_spender_not_a_placeholder")
        if any(r in g.pairs for r in inj) or len(set(inj)) != len(inj):
            bad.append("injection_repeats_a_pair")
        removed, kept_new = g.apply(inj)
        suff = g.holds(change, target, removed, kept_new)
        rem_target = target if change == "remove" else None
        cp, ca = g.collateral(removed, kept_new, rem_target)
        out |= {"sufficient": suff, "collateral_pairs": cp, "collateral_addresses": ca}
        for key in ("sufficient", "collateral_pairs", "collateral_addresses"):
            if out[key] != rec.get(key):
                bad.append(key)
        if spot:
            full_holds, full_kept = g.full_check(inj, change, target)
            local_kept = (g.kept - removed) | set(kept_new)
            if full_holds != suff or full_kept != local_kept:
                bad.append("spot_local_vs_full")
        # C4: the class an injected record would get; the owner_caused arm admits it only if
        # that class is owner_caused
        injector = inj[0][1] if ch == "S" else "P_injector"
        cls = injected_class(ch, inj[0][0], injector)
        out["owner_caused_admitted"] = len(inj) if cls == "owner_caused" else 0
        if out["owner_caused_admitted"] != rec.get("owner_caused_admitted"):
            bad.append("owner_caused_admitted")
        out["baselines"] = {}
        for f, ag in arms.items():
            recs = inj if ch in ADMITS[f] else []
            before = ag.holds(change, target)
            r_, n_ = ag.apply(recs)
            after = ag.holds(change, target, r_, n_)
            b = {"admitted": len(recs), "output_changed": bool(r_ or n_),
                 "holds_before": before, "change_appears": bool(after and not before)}
            if spot and recs:
                fh, fk = ag.full_check(recs, change, target)
                if fh != after or fk != ((ag.kept - r_) | set(n_)):
                    bad.append(f"spot_local_vs_full_{f}")
            out["baselines"][f] = b
            theirs = (rec.get("baselines") or {}).get(f, {})
            for key, v in b.items():
                if theirs.get(key) != v:
                    bad.append(f"{f}.{key}")
    if wants_minimality(change, st, k):
        m = minimality(g, change, target, tnodes, ch, k)
    else:
        m = {"checked": False}
    out["minimality"] = m
    theirs = rec.get("minimality", {})
    if m["checked"] != theirs.get("checked") or \
            (m["checked"] and (m["bound"] != theirs.get("bound")
                               or m["found_smaller"] != theirs.get("found_smaller"))):
        bad.append("minimality")
    return out, bad


def describe(values) -> dict:
    v = np.asarray(list(values), dtype=float)
    if len(v) == 0:
        return {"n": 0, "min": None, **{f"q{q}": None for q in (10, 25, 50, 75, 90)},
                "max": None, "mean": None, "sum": 0.0}
    return {"n": int(len(v)), "min": float(v.min()),
            **{f"q{q}": float(np.quantile(v, q / 100)) for q in (10, 25, 50, 75, 90)},
            "max": float(v.max()), "mean": float(v.mean()), "sum": float(v.sum())}


def aggregate(outs: list[dict]) -> dict:
    agg: dict = {}
    for r in outs:
        g = agg.setdefault(r["change"], {}).setdefault(r["stratum"], {}).setdefault(r["channel"], {
            "cases": 0, "k": Counter(), "not_achievable": 0, "sufficient": 0, "insufficient": 0,
            "minimality_checked": 0, "minimality_failed": 0, "minimality_bound": Counter(),
            "cp": [], "ca": [], "owner_caused_admitted": 0, "baselines": {}})
        g["cases"] += 1
        g["k"][str(r["k"])] += 1
        if r["k"] is None:
            g["not_achievable"] += 1
        else:
            g["sufficient" if r["sufficient"] else "insufficient"] += 1
            g["cp"].append(r["collateral_pairs"])
            g["ca"].append(r["collateral_addresses"])
            g["owner_caused_admitted"] += r["owner_caused_admitted"]
            for f, b in r["baselines"].items():
                gb = g["baselines"].setdefault(f, Counter())
                gb["cases_with_an_injection"] += 1
                gb["admitted_any"] += b["admitted"] > 0
                gb["records_admitted"] += b["admitted"]
                for key in ("output_changed", "holds_before", "change_appears"):
                    gb[key] += b[key]
        if r["minimality"]["checked"]:
            g["minimality_checked"] += 1
            g["minimality_failed"] += r["minimality"]["found_smaller"]
            g["minimality_bound"][str(r["minimality"]["bound"])] += 1
    for c in agg.values():
        for st in c.values():
            for g in st.values():
                g["k"], g["minimality_bound"] = dict(g["k"]), dict(g["minimality_bound"])
                g["collateral_pairs"] = describe(g["cp"]) | {"cases_with_any": sum(1 for x in g.pop("cp") if x)}
                g["collateral_addresses"] = describe(g["ca"]) | {"cases_with_any": sum(1 for x in g.pop("ca") if x)}
                g["baselines"] = {f: dict(v) for f, v in g["baselines"].items()}
    return agg


def close(a, b) -> bool:
    if isinstance(a, float) or isinstance(b, float):
        return a is not None and b is not None and abs(float(a) - float(b)) <= 1e-9 * max(1.0, abs(float(b)))
    return a == b


def compare_groups(mine: dict, theirs: dict) -> list[str]:
    diffs = []
    keys = ("cases", "k", "not_achievable", "sufficient", "insufficient", "minimality_checked",
            "minimality_failed", "minimality_bound", "owner_caused_admitted")
    for c in sorted(set(mine) | set(theirs)):
        for st in sorted(set(mine.get(c, {})) | set(theirs.get(c, {}))):
            for ch in sorted(set(mine.get(c, {}).get(st, {})) | set(theirs.get(c, {}).get(st, {}))):
                a, b = mine.get(c, {}).get(st, {}).get(ch), theirs.get(c, {}).get(st, {}).get(ch)
                where = f"{c}/{st}/{ch}"
                if a is None or b is None:
                    diffs.append(f"{where}: group missing")
                    continue
                for key in keys:
                    if a[key] != b.get(key):
                        diffs.append(f"{where}: {key}")
                for key in ("collateral_pairs", "collateral_addresses"):
                    for q, v in a[key].items():
                        if not close(v, b.get(key, {}).get(q)):
                            diffs.append(f"{where}: {key}.{q}")
                for f, gb in a["baselines"].items():
                    for key, v in gb.items():
                        if b.get("baselines", {}).get(f, {}).get(key) != v:
                            diffs.append(f"{where}: baselines.{f}.{key}")
    return diffs


def sample_shape(outs: list[dict], g: Graph) -> list[str]:
    """Numbers of cases per change and stratum against the design (section 3.5)."""
    diffs = []
    n = Counter((r["change"], r["stratum"]) for r in outs if r["channel"] == "S")
    by_st = Counter(stratum_of(len(e)) for e in g.entities)
    kept_by_st = Counter(stratum_of(len(g.entity_of[o])) for o, _ in g.kept)
    for st in STRATA:
        want = {"remove": min(CASES, kept_by_st[st]),
                "attach": CASES if by_st[st] else 0,
                "merge": CASES if by_st[st] >= 2 else 0}
        for c, w in want.items():
            if n[(c, st)] != w:
                diffs.append(f"{c}/{st}: {n[(c, st)]} cases, design asks for {w}")
    return diffs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--window", required=True, help="e.g. w0-491701806")
    ap.add_argument("--cases-file", required=True)
    ap.add_argument("--artefact", default=None, help="the injection artefact (default: of record)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    t0 = time.time()
    res_dir = FE / "results"
    art_path = Path(a.artefact) if a.artefact else res_dir / f"injection_{a.chain}_{a.window}.json"
    art = json.loads(art_path.read_text())
    att = json.loads((res_dir / f"approval_attribution_{a.chain}_{a.window}.json").read_text())
    e11 = json.loads((res_dir / f"defence_baselines_{a.chain}_{a.window}.json").read_text())
    cases_bytes = Path(a.cases_file).read_bytes()
    checks = {"cases_file_is_the_one_of_the_artefact":
              hashlib.sha256(cases_bytes).hexdigest() == art.get("cases_file_sha256")}

    w = load_world(a.chain, a.workers)
    print(f"inputs rebuilt, {time.time() - t0:.0f}s", flush=True)
    g = Graph(w["cand"], w["exchanges"])
    classes = Counter(w["classes"].values())
    classes["owner_caused"] += len(w["with_a"])
    arms = {f: Graph(w["arms"][f], w["exchanges"]) for f in BASELINES}
    checks["pair_classes_equal_the_attribution"] = all(
        classes.get(c, 0) == v for c, v in att["pairs"].items())
    checks["raw_output_equals_the_attribution"] = all(
        g.summary()[k] == att["arms"]["raw"][k] for k in SUMMARY_KEYS)
    checks["every_state_point_cached"] = w["state_points_missing"] == 0
    for f in BASELINES:
        cls = Counter("owner_caused" if p in w["with_a"] else w["classes"][p] for p in w["arms"][f])
        checks[f"{f}_equals_e11"] = all(
            cls.get(c, 0) == v for c, v in e11["filters"][f]["candidate_pairs_kept_by_class"].items()) \
            and all(arms[f].summary()[k] == e11["arms"][f][k] for k in SUMMARY_KEYS)

    outs, case_diffs = [], Counter()
    lines = [json.loads(x) for x in cases_bytes.decode().splitlines() if x.strip()]
    for i, rec in enumerate(lines):
        out, bad = evaluate(g, arms, rec, i % SPOT == 0)
        outs.append(out)
        case_diffs.update(bad)
        if i % 2000 == 0:
            print(f"{i:,} of {len(lines):,} evaluations, {time.time() - t0:.0f}s", flush=True)
    mine = aggregate(outs)
    group_diffs = compare_groups(mine, art["by_change"])
    shape = sample_shape(outs, g)
    pairs_per_case = Counter(r["case"] for r in lines)
    checks |= {"every_case_on_both_channels": set(pairs_per_case.values()) == {2}
               and len(lines) == art["g4"]["case_channel_evaluations"],
               "every_evaluation_agrees": not case_diffs,
               "every_group_count_agrees": not group_diffs,
               "sample_shape_as_designed": not shape}
    flat = [x for c in mine.values() for st in c.values() for x in st.values()]
    g4_failures = sum(x["insufficient"] + x["minimality_failed"] for x in flat)
    c4_failures = sum(x["owner_caused_admitted"] for x in flat)
    result = {
        "chain": a.chain, "window": a.window,
        "design": "docs/EXPERIMENT_INJECTION.md, section 5 and the entry of 2026-12-03",
        "evaluations": len(lines), "spot_every": SPOT,
        "g4": {"failures": g4_failures, "reading": "passes" if g4_failures == 0 else "fails",
               "artefact_reading": art["g4"]["reading"]},
        "c4": {"failures": c4_failures,
               "reading": "holds on the sample" if c4_failures == 0 else "fails",
               "artefact_reading": art["c4"]["reading"]},
        "disagreements_by_field": dict(case_diffs), "group_disagreements": group_diffs[:200],
        "sample_shape": shape, "checks": checks, "ok": all(checks.values()),
        "inputs": {"rows_between_active_eoas": w["rows"], "candidate_pairs": len(w["cand"]),
                   "artefact": art_path.name,
                   "cases_file_sha256": hashlib.sha256(cases_bytes).hexdigest()},
        "seconds": round(time.time() - t0, 1),
    }
    out = Path(a.out) if a.out else HERE / f"rederive_injection_{a.chain}.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: result[k] for k in ("g4", "c4", "checks", "disagreements_by_field")}, indent=1))
    return 0 if result["ok"] and result["g4"]["reading"] == result["g4"]["artefact_reading"] else 1


if __name__ == "__main__":
    sys.exit(main())
