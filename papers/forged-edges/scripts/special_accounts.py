#!/usr/bin/env python3
"""System addresses classed as active EOAs: do they reach any output of the self-authorization runs?

Purpose
-------
On 2026-11-24 it was found that the account cache classes
the precompiles 0x...01 and 0x...02 as active EOAs on Arbitrum One (their nonce is positive on that
chain), and the cache shows the same for the zero address on Optimism. No key controls these
addresses, so a pair with such an end is not a pair between two accounts with owners, and its
presence in an output of record would be an error of the runs. This script finds every address
below 0x10000 that the cache classes as an active EOA (the zero address, the precompiles, the
rollups' system ranges) and counts, for each arm of record and each degree limit of E9, the kept
pairs and the entities that contain one.

Reading, fixed on 2026-11-24 before any count: "no output of record contains such an address" if
every count of kept pairs is zero; otherwise the arms and limits at which one appears are named,
and the results of record that rest on those arms must say so.

Arms (as the runs of record): raw; no_forged and owner_caused with the classes of the attribution
(`approval_attribution.py`); no_forged' and owner_caused' with the classes of E8 (R1, R3, F1),
recomputed here as `evidence_kinds.py` recomputes them. Limits 5, 10, 20 and 50.
Not covered: the filters of E11 (they need the state calls of `defence_baselines.py`); the
deposit-reuse runs (E3) and E10 use their own account rules and are checked separately.

Added on 2026-11-24 after the first run on Arbitrum One, which found one such entity in every
output (a description, no reading): the comparisons of record (raw against no_forged and against
owner_caused, as the attribution and E9; no_forged against owner_caused, old and E8 classes, as
E8) at each limit, with and without the candidate pairs that touch these addresses, and the list
of comparisons whose moves / small / barely label differs between the two.

Inputs: the Approval corpus and the caches of the runs of record (account kinds, receipts,
transaction bodies, state calls), all offline. Output: `results/special_accounts_<chain>_w...json`.
Validation: the old and the E8 classes equal those of the E8 artefact; nothing is missing.
Side effects: none beyond the output. Complexity: one scan of the Approval corpus.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import defence_baselines as db  # noqa: E402
import evidence_kinds as ek  # noqa: E402
import self_authorization as sa  # noqa: E402
import undecided_pairs as up  # noqa: E402

ep, dr = sa.ep, sa.dr
REPO = sa.REPO
SPECIAL_BELOW = 1 << 16
LIMITS = (5, 10, 20, 50)
NONE_FOUND = "no output of record contains such an address"
COMPARISONS = {"raw_vs_no_forged": ("raw", "no_forged"),
               "raw_vs_owner_caused": ("raw", "owner_caused"),
               "no_forged_vs_owner_caused": ("no_forged", "owner_caused"),
               "no_forged_e8_vs_owner_caused_e8": ("no_forged_e8", "owner_caused_e8")}
SHARES = ("pairs_differing_share", "addresses_differing_share", "entities_differing_share")


def special_addresses(status: dict[str, str]) -> list[str]:
    """Addresses below 0x10000 that the cache classes as active EOAs (code 'a')."""
    return sorted(a for a, k in status.items()
                  if k == acct.CACHE_CODE[acct.EOA_ACTIVE] and int(a, 16) < SPECIAL_BELOW)


def node_ids(nodes: np.ndarray, addresses: list[str]) -> np.ndarray:
    """Ids (rows of `nodes`, an (n, 20) uint8 array) of the addresses present."""
    if not addresses or not len(nodes):
        return np.zeros(0, np.int64)
    want = np.array([np.frombuffer(bytes.fromhex(a[2:]), np.uint8) for a in addresses])
    return np.flatnonzero(dr.rows_in(nodes, want))


def touch(arm: dict, special: np.ndarray) -> dict:
    """Kept pairs with an end in `special`, entities that hold one, and their addresses."""
    ko, ks, labels = arm["ko"], arm["ks"], arm["labels"]
    pairs = int((np.isin(ko, special) | np.isin(ks, special)).sum()) if len(ko) else 0
    ents = {int(labels[i]) for i in special.tolist() if labels[i] >= 0}
    addrs = int(np.isin(labels, list(ents)).sum()) if ents else 0
    return {"kept_pairs": pairs, "entities": len(ents), "addresses_in_those_entities": addrs}


def degrees(o_ids, s_ids, mask, special: np.ndarray) -> dict:
    out = np.bincount(o_ids[mask], minlength=0)
    inn = np.bincount(s_ids[mask], minlength=0)
    res = {}
    for i in special.tolist():
        res[str(i)] = {"out": int(out[i]) if i < len(out) else 0,
                       "in": int(inn[i]) if i < len(inn) else 0}
    return res


def comparisons_with_and_without(o_ids, s_ids, n_nodes, masks: dict, touching: np.ndarray,
                                 limits=None) -> tuple[dict, list]:
    """The comparisons of record at each limit on all candidate pairs and on those that do not
    touch a special address; the comparisons whose label differs between the two."""
    out, changed = {}, []
    for lim in (limits or LIMITS):
        per = {}
        for name, (x, y) in COMPARISONS.items():
            row = {}
            for variant, keep in (("with", np.ones(len(o_ids), bool)), ("without", ~touching)):
                ax = sa.heuristic(o_ids[masks[x] & keep], s_ids[masks[x] & keep], n_nodes, lim)
                ay = sa.heuristic(o_ids[masks[y] & keep], s_ids[masks[y] & keep], n_nodes, lim)
                c = sa.compare(ax, ay, n_nodes)
                row[variant] = {k: c[k] for k in SHARES} | {"reading": c["reading"]}
            if row["with"]["reading"] != row["without"]["reading"]:
                changed.append(f"{name} at L={lim}")
            per[name] = row
        out[str(lim)] = per
    return out, changed


def run(chain, chain_dir, results_dir, status_fn, status_table, receipts_fn, bodies_fn, calls_fn,
        labels, workers, min_coverage, labels_dir, log=print) -> dict:
    t0 = time.time()
    captured: dict = {}
    original = sa.candidates

    def capture(*a, **k):
        out = original(*a, **k)
        captured.update(out)
        return out

    sa.candidates = capture
    try:
        b = up.build(chain, chain_dir, results_dir, status_fn, receipts_fn, labels, workers, None,
                     min_coverage, labels_dir, log)
    finally:
        sa.candidates = original
    nodes = captured["nodes"]
    o_ids, s_ids, n_nodes, codes, rows, need_idx = (b["o_ids"], b["s_ids"], b["n_nodes"],
                                                    b["codes"], b["rows"], b["need_idx"])
    m = len(codes)
    U, F, OC = (aa.PAIR_CODE[aa.UNRESOLVED], aa.PAIR_CODE[aa.FORGED],
                aa.PAIR_CODE[aa.OWNER_CAUSED])
    # E8 classes, as evidence_kinds.run recomputes them
    asked = [r for r in rows if codes[need_idx[r["pair"]]] in (U, F)]
    hashes = sorted({r["tx"] for r in asked})
    expected = {h: b["receipts"][h]["receipt"]["from"] for h in hashes if h in b["receipts"]}
    bodies, body_stats = bodies_fn(hashes, expected)
    cands = [(r, c) for r in asked
             if codes[need_idx[r["pair"]]] == U and r["tx"] in bodies
             for c in up.find_permits(bodies[r["tx"]]["input"], r["owner"], r["spender"])]
    answers, call_stats = calls_fn(ek.state_points(cands))
    permit_ok = {id(r): True for (r, _), ok in zip(cands, ek.verify_candidates(cands, answers)) if ok}
    up.record_flags(rows, codes, need_idx, bodies, permit_ok)
    primary = up.classes_after(m, codes, rows, need_idx)

    found = special_addresses(status_table)
    special = node_ids(nodes, found)
    masks = {"raw": np.ones(m, bool),
             "no_forged": codes != F, "owner_caused": codes == OC,
             "no_forged_e8": primary != F, "owner_caused_e8": primary == OC}
    in_candidates = (np.isin(o_ids, special) | np.isin(s_ids, special)) if len(special) else \
        np.zeros(m, bool)
    per = {}
    total = 0
    for name, mask in masks.items():
        per[name] = {"candidate_pairs_touching": int((in_candidates & mask).sum()),
                     "degrees": degrees(o_ids, s_ids, mask, special), "limits": {}}
        for lim in LIMITS:
            arm = sa.heuristic(o_ids[mask], s_ids[mask], n_nodes, lim)
            t = touch(arm, special)
            per[name]["limits"][str(lim)] = t
            total += t["kept_pairs"]
    cmp, changed = comparisons_with_and_without(o_ids, s_ids, n_nodes, masks, in_candidates)
    named = sorted({f"{name} at L={lim}" for name, v in per.items()
                    for lim, t in v["limits"].items() if t["kept_pairs"]})
    return {"chain": chain, "question": "do addresses below 0x10000 that the cache classes as "
            "active EOAs reach any output of the self-authorization runs of record?",
            "reading_fixed": NONE_FOUND + " if every count of kept pairs is zero; fixed "
            "2026-11-24 before any count",
            "window": b["window"], "labels": b["labels"],
            "special_addresses_classed_active": found,
            "of_which_among_the_candidate_accounts": [
                "0x" + nodes[i].tobytes().hex() for i in special.tolist()],
            "node_ids": {str(i): "0x" + nodes[i].tobytes().hex() for i in special.tolist()},
            "candidate_pairs": int(m),
            "candidate_pairs_touching": int(in_candidates.sum()),
            "arms": per,
            "comparisons_with_and_without_them": cmp,
            "labels_that_change_without_them": changed,
            "classes": {"old": up.class_counts(codes), "primary": up.class_counts(primary)},
            "transactions": {k: v for k, v in body_stats.items() if k != "audit"},
            "state_calls": call_stats,
            "receipts": {k: v for k, v in b["receipt_stats"].items() if k != "audit"},
            "reading": NONE_FOUND if total == 0 else "found in: " + "; ".join(named),
            "seconds": round(time.time() - t0, 1)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=sorted(up.TX_ENDPOINTS))
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--cache-dir", default=str(HERE.parent / "data"))
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--min-coverage", type=float, default=sa.DEFAULT_MIN_COVERAGE)
    a = ap.parse_args(argv)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cache = Path(a.cache_dir)
    status_path = cache / "account_status" / f"{a.chain}.json"
    status_table = json.loads(status_path.read_text())["status"]

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    def receipts_fn(hashes):
        return aa.fetch_receipts(hashes, aa.RECEIPT_ENDPOINTS[a.chain], aa.receipt_call,
                                 cache / "receipts" / f"{a.chain}.jsonl", offline=True,
                                 log=lambda *_: None)

    def bodies_fn(hashes, expected):
        return up.fetch_transactions(hashes, up.TX_ENDPOINTS[a.chain], up.rpc_call, expected,
                                     cache / "transactions" / f"{a.chain}.jsonl", True)

    def calls_fn(points):
        return up.fetch_calls(points, [], up.rpc_call, db.CANARY[a.chain],
                              cache / "calls" / f"{a.chain}.jsonl", True)

    result = run(a.chain, Path(a.approvals_dir) / a.chain, Path(a.results_dir), status_fn,
                 status_table, receipts_fn, bodies_fn, calls_fn, a.labels, a.workers,
                 a.min_coverage, dr.LABELS_DIR)
    out_dir = Path(a.out_dir)
    e8_path = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], False, True,
                                         stem="undecided_pairs")
    e8 = json.loads(e8_path.read_text()) if e8_path.exists() else None
    checks = {"e8_artefact_found": e8 is not None,
              "no_receipt_missing": result["receipts"].get("missing", 0) == 0,
              "no_body_missing": result["transactions"].get("missing", 0) == 0,
              "no_state_call_missing": result["state_calls"].get("missing", 0) == 0}
    if e8 is not None:
        checks["old_classes_equal_e8"] = result["classes"]["old"] == e8["pairs"]["old"]
        checks["primary_classes_equal_e8"] = result["classes"]["primary"] == e8["pairs"]["primary"]
    result["run_status"] = "of record"
    result["validation"] = {"ok": all(checks.values()), "checks": checks}
    result["manifest"] = {"script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                          "account_cache_sha256": hashlib.sha256(status_path.read_bytes()).hexdigest(),
                          "started_utc": started,
                          "ended_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], False,
                                     result["validation"]["ok"], stem="special_accounts")
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{a.chain}: {len(result['special_addresses_classed_active'])} special addresses classed "
          f"active, {result['candidate_pairs_touching']} candidate pairs touch them; "
          f"{result['reading']}; validation {'ok' if result['validation']['ok'] else 'FAILED'} -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
