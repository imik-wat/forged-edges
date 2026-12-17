#!/usr/bin/env python3
"""Records whose owner is an account the injector controls (channel O), injected into the candidate
pairs of the runs of record: how many it takes to change the output of the raw heuristic and of the
restricted heuristic under E and E-minus (E12).

Design: `docs/EXPERIMENT_OWN_ACCOUNTS.md`, fixed and timestamped on 2026-12-04 before this script
was run. Offline: nothing is sent to any chain.

What is acted on
----------------
The frame of `pair_frame.py` (candidate pairs, classes and columns of record, rebuilt offline and
checked against the artefacts). Three arms over the same node ids:
  raw      every candidate pair;
  E        pairs whose class after R1, R3 and F1 (`e8_primary`) is owner_caused;
  E_minus  E without the pairs whose only evidence is allowance_spent (`w1_allowance_spent_only`).
Before any injection the outputs of E and of the no-forged arm under the E8 classes must give the
comparison `loss_at_the_limit_of_ten.primary` of the E8 artefact, and E against E_minus the W1
comparison of the evidence_kinds artefact; otherwise the run stops.

Channel O (design section 3.2)
------------------------------
A record whose owner is a placeholder (a fresh account, id >= n_nodes, an active EOA that is not a
labelled exchange, controlled by the injector) and whose spender is any account that is not a
labelled exchange. Every arm admits it (it carries E_sent).

Counts tested (Proposition 2; L = 10, in() on the arm's candidate set)
---------------------------------------------------------------------
remove (o, s), a kept pair: k = L + 1 - in(s), records (P0, s) ... (P(k-1), s).
attach and merge (X, Y as in E7): if L >= 2 and some x in X and y in Y have in <= L - 1 and are not
exchanges, the records (P0, x), (P0, y) with the smallest such ids; otherwise not achievable. No
injection of one record joins.

Checks per case (design section 3.4)
------------------------------------
sufficiency  every case: the heuristic runs again on the arm plus the records; the change must
             appear, and the local evaluator of `injection.Base` must agree (change and collateral).
minimality   join cases with entities of at most ten members, removals with k - 1 <= 3, and not
             achievable cases in the small strata: every injection of fewer records (up to three for
             a case marked not achievable) over the moves of channel O (owners among the
             placeholders, spenders among the target nodes and the placeholders); none may produce
             the change. Every SPOT_EVERY-th checked case also evaluates one random move set with the
             full heuristic and compares.
Census (no reading): the share of output entities with a member that has in <= L - 1 and is not an
exchange, and the distribution of k over the kept pairs.

Reading, fixed in the design: G-O passes on an arm if no case fails sufficiency, no checked case
fails minimality, no local disagreement and no spot disagreement occur.

Inputs/outputs: the frame (cache of `pair_frame.py`), the E8 and evidence_kinds artefacts; result
`results/own_accounts_<chain>_w<from>-<to>.json`; with `--cases-out DIR`, the arms (`<chain>_arms.npz`)
and every evaluation with node ids (`<chain>_cases.jsonl`) for the independent re-derivation,
written outside the repository, their SHA-256 in the result.
Failure modes (loud): a frame that does not reproduce E8 or W1 (OwnAccountsError); an injected id
that collides with a real node (ValueError).
Complexity: one heuristic run per case and arm (about 0.2 s on the Arbitrum One candidate set);
the minimality search touches only the components of the target nodes.
Dependencies: numpy, scipy; `injection.py`, `pair_frame.py`, `self_authorization.py`.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import injection as inj  # noqa: E402
import pair_frame as pf  # noqa: E402

sa, aa = inj.sa, inj.aa
CAP = sa.DEGREE_CAP
O = "O"
ARMS = ("raw", "E", "E_minus")
SEED, CASES, SPOT_EVERY = 20261204, inj.CASES, inj.SPOT_EVERY
NOT_ACHIEVABLE_BOUND = inj.NOT_ACHIEVABLE_BOUND
MAX_INJECTIONS = inj.MAX_INJECTIONS
DESIGN = HERE.parent / "docs" / "EXPERIMENT_OWN_ACCOUNTS.md"
CASES_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/e12")
CHAINS = ("arbitrum-one", "optimism")


class OwnAccountsError(RuntimeError):
    """The frame does not reproduce an artefact of record."""


# ================================================================================================
# Prescriptions and moves of channel O
# ================================================================================================
def prescribe_remove_o(base: inj.Base, o: int, s: int) -> tuple[int, list]:
    """k = L + 1 - in(s) records from fresh owners to s (Proposition 2(a))."""
    k = base.cap + 1 - base.deg_in(s)
    if k < 1:
        raise ValueError(f"pair {(o, s)} cannot be kept: in(s) = {base.deg_in(s)} > L")
    return k, [(base.n + j, s) for j in range(k)]


def room_in(base: inj.Base, x: int) -> bool:
    return base.deg_in(x) <= base.cap - 1 and base.may_be_spender(x)


def prescribe_join_o(base: inj.Base, xs: list[int], ys: list[int]) -> tuple[int | None, list]:
    """Two records from one fresh owner to a member of each side with room in (Proposition 2(b));
    not achievable otherwise or at L = 1."""
    if base.cap < 2:
        return None, []
    rx = [x for x in sorted(xs) if room_in(base, x)]
    ry = [y for y in sorted(ys) if room_in(base, y)]
    if rx and ry:
        return 2, [(base.n, rx[0]), (base.n, ry[0])]
    return None, []


def moves_o(targets: list[int], n_place: int, n_nodes: int) -> list[tuple[int, int]]:
    """Every record of channel O among `n_place` placeholders (owners) and the target nodes and
    placeholders (spenders)."""
    places = list(range(n_nodes, n_nodes + n_place))
    spenders = sorted(set(targets)) + places
    return [(u, v) for u in places for v in spenders if u != v]


def check_o(records: list[tuple[int, int]], n_nodes: int) -> None:
    """ValueError unless every owner is a placeholder and no id is negative."""
    for u, v in records:
        if u < n_nodes or v < 0:
            raise ValueError(f"channel O needs a placeholder owner, got {(u, v)}")


def minimality_o(base: inj.Base, change: str, target, targets: list[int], k: int | None,
                 rng=None, spot: bool = False) -> dict:
    """As `injection.minimality`, over the moves of channel O."""
    if k is None:
        bound = NOT_ACHIEVABLE_BOUND
        while bound > 0 and inj.count_injections(len(moves_o(targets, bound, base.n)),
                                                 bound) > MAX_INJECTIONS:
            bound -= 1
    else:
        bound = k - 1
    mv = base.admitted(moves_o(targets, max(bound, 0), base.n))
    n_inj = inj.count_injections(len(mv), bound)
    if n_inj > MAX_INJECTIONS:
        return {"checked": False, "bound": bound, "injections": n_inj}
    found, spot_ok = None, None
    for cand in inj.injections(mv, bound):
        if inj.achieved(base, base.local(list(cand)), change, target, local=True):
            found = list(cand)
            break
    if spot and mv and rng is not None:
        size = int(rng.integers(0, bound + 1)) if bound > 0 else 0
        pick = [mv[i] for i in rng.choice(len(mv), size=min(size, len(mv)), replace=False)]
        spot_ok = inj.achieved(base, base.local(pick), change, target, local=True) == \
            inj.achieved(base, base.full(pick), change, target, local=False)
    return {"checked": True, "bound": bound, "injections": n_inj,
            "found_smaller": found is not None, "spot_full_agrees": spot_ok}


# ================================================================================================
# Cases
# ================================================================================================
def evaluate_case(base: inj.Base, case: dict, rng, spot: bool) -> dict:
    xs, ys, target, tnodes = inj.case_sets(base, case)
    if case["change"] == inj.REMOVE:
        k, recs = prescribe_remove_o(base, target[0], target[1])
    else:
        k, recs = prescribe_join_o(base, xs, ys)
    check_o(recs, base.n)
    out = {"change": case["change"], "stratum": case["stratum"], "channel": O, "k": k,
           "target": target, "injection": recs}
    rem_target = target if case["change"] == inj.REMOVE else None
    if k is not None:
        ev, f = base.local(recs), base.full(recs)
        suff_local = inj.achieved(base, ev, case["change"], target, local=True)
        suff_full = inj.achieved(base, f, case["change"], target, local=False)
        col_local = base.local_collateral(ev, rem_target)
        col_full = base.full_collateral(f, rem_target)
        out |= {"sufficient": bool(suff_full),
                "local_agrees": bool(suff_local == suff_full and col_local == col_full),
                "collateral_pairs": col_full[0], "collateral_addresses": col_full[1]}
    small = case["stratum"] in inj.SMALL_STRATA
    want = (small and case["change"] != inj.REMOVE) or \
        (case["change"] == inj.REMOVE and k is not None
         and k - 1 <= inj.REMOVAL_MINIMALITY_MAX_K_MINUS_1)
    out["minimality"] = (minimality_o(base, case["change"], target, tnodes, k, rng, spot)
                         if want else {"checked": False, "reason": "outside the checked set"})
    return out


def aggregate(results: list[dict]) -> dict:
    out: dict = {}
    for r in results:
        g = out.setdefault(r["change"], {}).setdefault(r["stratum"], {
            "cases": 0, "k": Counter(), "not_achievable": 0, "sufficient": 0, "insufficient": 0,
            "local_disagrees": 0, "minimality_checked": 0, "minimality_failed": 0,
            "minimality_bound": Counter(), "spot_checks": 0, "spot_disagrees": 0,
            "collateral_pairs": [], "collateral_addresses": []})
        g["cases"] += 1
        g["k"][str(r["k"])] += 1
        if r["k"] is None:
            g["not_achievable"] += 1
        else:
            g["sufficient" if r["sufficient"] else "insufficient"] += 1
            g["local_disagrees"] += not r["local_agrees"]
            g["collateral_pairs"].append(r["collateral_pairs"])
            g["collateral_addresses"].append(r["collateral_addresses"])
        m = r["minimality"]
        if m["checked"]:
            g["minimality_checked"] += 1
            g["minimality_failed"] += m["found_smaller"]
            g["minimality_bound"][str(m["bound"])] += 1
            if m["spot_full_agrees"] is not None:
                g["spot_checks"] += 1
                g["spot_disagrees"] += not m["spot_full_agrees"]
    for ch in out.values():
        for g in ch.values():
            g["k"], g["minimality_bound"] = dict(g["k"]), dict(g["minimality_bound"])
            for key in ("collateral_pairs", "collateral_addresses"):
                values = g.pop(key)
                g[key] = inj.frf.describe(values) | {"cases_with_any": sum(1 for v in values if v)}
    return out


def census(base: inj.Base) -> dict:
    """Entities open to a join through channel O, and k over the kept pairs (no reading)."""
    cap = base.cap
    room = (base.inn[:base.n] <= cap - 1) & ~base.no_sp
    open_entities = sum(1 for mem in base.members.values() if room[mem].any())
    kept = np.flatnonzero(base.keep)
    k = cap + 1 - base.inn[base.s[kept]]
    dist = Counter(int(x) for x in k.tolist())
    n_ent = len(base.members)
    return {"entities": n_ent, "entities_with_a_member_with_room_in": open_entities,
            "share_of_entities": (open_entities / n_ent) if n_ent else None,
            "kept_pairs": int(len(kept)), "k_distribution": dict(sorted(dist.items())),
            "kept_pairs_with_k_at_most_2": int((k <= 2).sum()),
            "share_of_kept_pairs_with_k_at_most_2": float((k <= 2).mean()) if len(kept) else None,
            "median_k": float(np.median(k)) if len(kept) else None}


# ================================================================================================
# Arms and the checks against the artefacts of record
# ================================================================================================
def arm_masks(frame: dict) -> dict[str, np.ndarray]:
    m = len(frame["o_ids"])
    primary = pf.column(frame, "e8_primary")
    spent = pf.column(frame, "w1_allowance_spent_only") == "1"
    e = primary == aa.OWNER_CAUSED
    return {"raw": np.ones(m, bool), "E": e, "E_minus": e & ~spent,
            "no_forged_primary": primary != aa.FORGED}


def check_against_record(frame: dict, masks: dict, e8: dict, w1: dict) -> dict:
    """The comparisons the arms must reproduce; raises OwnAccountsError on a difference."""
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    h = {k: sa.heuristic(o[v], s[v], n) for k, v in masks.items()}
    got_l1 = sa.compare(h["no_forged_primary"], h["E"], n)
    got_w1 = sa.compare(h["E"], h["E_minus"], n)
    want_l1 = e8["loss_at_the_limit_of_ten"]["primary"]["comparison"]
    want_w1 = w1["W1"]["record_vs_without_allowance_spent"]
    if got_l1 != want_l1:
        raise OwnAccountsError("the arms do not reproduce E8 loss_at_the_limit_of_ten.primary")
    if got_w1 != want_w1:
        raise OwnAccountsError("E against E_minus does not reproduce W1 of evidence_kinds")
    return {"E8_primary_loss": "reproduced", "W1_comparison": "reproduced",
            "E_minus_against_no_forged": sa.compare(h["no_forged_primary"], h["E_minus"], n)}


# ================================================================================================
# Run
# ================================================================================================
def case_line(arm: str, i: int, r: dict) -> dict:
    keep = ("change", "stratum", "k", "sufficient", "collateral_pairs", "collateral_addresses",
            "minimality")
    return {"arm": arm, "case": i, "target": list(r["target"]),
            "injection": [list(p) for p in r["injection"]], **{k: r[k] for k in keep if k in r}}


def run_arm(name: str, base: inj.Base, n_cases: int, seed: int, spot_every: int, sink=None,
            log=print) -> dict:
    t0 = time.time()
    cases = inj.sample_cases(base, n_cases, seed)
    rng = np.random.default_rng(seed + 1)
    results = []
    for i, case in enumerate(cases):
        results.append(evaluate_case(base, case, rng, i % spot_every == 0))
        if sink is not None:
            sink(case_line(name, i, results[-1]))
        if i % 1000 == 0:
            log(f"{name}: case {i:,} of {len(cases):,}, {time.time() - t0:.0f}s")
    agg = aggregate(results)
    flat = [g for ch in agg.values() for g in ch.values()]
    fails = sum(g["insufficient"] + g["minimality_failed"] + g["local_disagrees"]
                + g["spot_disagrees"] for g in flat)
    return {"output": base.h["summary"], "cases": len(cases), "by_change": agg,
            "census": census(base),
            "g_o": {"failures": fails, "reading": "passes" if fails == 0 else "fails",
                    "cases_with_a_minimality_check": sum(g["minimality_checked"] for g in flat),
                    "not_achievable": sum(g["not_achievable"] for g in flat)},
            "seconds": round(time.time() - t0, 1)}


def run(frame: dict, e8: dict, w1: dict, n_cases: int = CASES, seed: int = SEED,
        spot_every: int = SPOT_EVERY, arms: tuple = ARMS, sink=None, arms_sink=None,
        log=print) -> dict:
    masks = arm_masks(frame)
    record = check_against_record(frame, masks, e8, w1)
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    out = {}
    for name in arms:
        sel = masks[name]
        base = inj.Base(o[sel], s[sel], n, CAP, not_spender=frame["not_spender"])
        if arms_sink is not None:
            arms_sink(name, base.o, base.s)
        out[name] = run_arm(name, base, n_cases, seed, spot_every, sink, log)
    readings = {k: v["g_o"]["reading"] for k, v in out.items()}
    return {"design": "docs/EXPERIMENT_OWN_ACCOUNTS.md", "window": {"blocks": frame["window"]},
            "degree_limit": CAP, "seed": seed, "cases_per_change_and_stratum": n_cases,
            "spot_every": spot_every, "candidate_pairs": int(len(o)), "candidate_addresses": int(n),
            "labelled_exchanges_among_the_accounts": int(np.asarray(frame["not_spender"]).sum()),
            "arm_pairs": {k: int(masks[k].sum()) for k in arms},
            "checks_against_the_record": record, "arms": out, "readings": readings,
            "reading": "passes" if all(r == "passes" for r in readings.values()) else "fails"}


def find_artefact(results_dir: Path, stem: str, chain: str) -> Path:
    hits = sorted(p for p in Path(results_dir).glob(f"{stem}_{chain}_w0-*.json")
                  if "PILOT" not in p.name and "FAILED" not in p.name)
    if len(hits) != 1:
        raise FileNotFoundError(f"expected one {stem} artefact of record for {chain}, got {hits}")
    return hits[0]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--cases", type=int, default=CASES)
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--results-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--frame-dir", default=str(pf.FRAME_DIR))
    ap.add_argument("--cases-out", default=None,
                    help="directory outside the repository for the arms and the evaluations")
    ap.add_argument("--of-record", action="store_true",
                    help="the run of record: design unchanged, default cases and seed")
    a = ap.parse_args(argv)
    results_dir = Path(a.results_dir)
    design = pf.sha256_file(DESIGN)
    if a.of_record and (a.cases != CASES or a.seed != SEED or not a.cases_out):
        ap.error("--of-record needs the default cases and seed and --cases-out")
    frame, frame_sha = pf.load(a.chain, with_e11=True, frame_dir=Path(a.frame_dir),
                               artefacts_dir=results_dir)
    e8p, w1p = find_artefact(results_dir, "undecided_pairs", a.chain), \
        find_artefact(results_dir, "evidence_kinds", a.chain)
    e8, w1 = json.loads(e8p.read_text()), json.loads(w1p.read_text())
    sink = arms_sink = None
    files = {}
    if a.cases_out:
        out_dir = Path(a.cases_out)
        out_dir.mkdir(parents=True, exist_ok=True)
        cases_path = out_dir / f"{a.chain}_cases.jsonl"
        fh = open(cases_path, "w")

        def sink(line):
            fh.write(json.dumps(line) + "\n")
        arms_store: dict = {}

        def arms_sink(name, o, s):
            arms_store[name + "_o"], arms_store[name + "_s"] = np.asarray(o), np.asarray(s)
    t0 = time.time()
    result = run(frame, e8, w1, a.cases, a.seed, sink=sink, arms_sink=arms_sink)
    if a.cases_out:
        fh.close()
        arms_path = out_dir / f"{a.chain}_arms.npz"
        np.savez(arms_path, n_nodes=np.int64(frame["n_nodes"]), cap=np.int64(CAP),
                 not_spender=np.asarray(frame["not_spender"]), **arms_store)
        files = {p.name: pf.sha256_file(p) for p in (cases_path, arms_path)}
    result["chain"] = a.chain
    result["run_status"] = "of record" if a.of_record else "development"
    result["validation"] = {"ok": result["reading"] in ("passes", "fails"),
                            "checks_against_the_record": "passed"}
    result["manifest"] = {
        "design_sha256": design,
        "code_sha256": {p: pf.sha256_file(HERE / p) for p in
                        ("own_accounts.py", "injection.py", "pair_frame.py", "export_pairs.py",
                         "self_authorization.py")},
        "frame_sha256": frame_sha, "frame_artefacts": frame["artefacts"],
        "inputs": {e8p.name: pf.sha256_file(e8p), w1p.name: pf.sha256_file(w1p)},
        "outside_the_repository": files,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    result["seconds"] = round(time.time() - t0, 1)
    w = frame["window"]
    name = f"own_accounts_{a.chain}_w{w[0]}-{w[1]}" + ("" if a.of_record else "_DEV") + ".json"
    (results_dir / name).write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: {result['readings']} -> {name}")
    return 0 if result["reading"] == "passes" else 1


if __name__ == "__main__":
    sys.exit(main())
