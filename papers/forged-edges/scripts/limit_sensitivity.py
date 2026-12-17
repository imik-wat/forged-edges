#!/usr/bin/env python3
"""Sensitivity of the attribution to the degree limit (experiment E9).

Question
--------
The self-authorization heuristic keeps a candidate pair only if its owner names at most L
spenders and its spender is named by at most L owners; the heuristic as published uses L = 10,
and so do `self_authorization.py` and `approval_attribution.py`. On both chains most forged pairs
are removed by that limit, not by any check of who caused a record (on Optimism four senders that
name more than 10,000 owners each). This script asks how the attribution's findings change when
L is 5, 20 or 50 instead of 10: how many forged pairs reach the output, how many pairs the owner
caused are pushed out of it by forged pairs, and what the two bounding comparisons read.

Method
------
The candidate pairs and their classes are built once, with the functions and caches of
`approval_attribution.py` (same steps as its `run`, offline: account kinds and receipts come from
the caches and a missing one fails validation). The classes do not depend on L. For each L the
three arms of the attribution (raw, no_forged, owner_caused) are clustered with the unchanged
heuristic of `self_authorization.py` (`heuristic(..., cap=L)`, the same L for owners and
spenders) and compared as that script compares them. At L = 10 every count must equal the
attribution artefact of record of the same window; that check guards the steps repeated here.

Readings, fixed on 2026-11-23 before any run at a limit other than ten
----------------------------------------------------------------------
At each limit, the rule of `approval_attribution.py` unchanged: the lower bound is raw against
no_forged, the upper bound raw against owner_caused, each read by the comparison rule of
`self_authorization.py` (moves: at least 0.01 of kept pairs, of clustered addresses or of
entities differ; barely: all three below 0.001; small: otherwise), and the verdict is "moves" only
if the lower bound moves, "not attributed" if only the upper bound does, otherwise the upper
bound's reading. Across the four limits, per chain, the finding is said to:
  not depend on the limit   if the verdict is the same at L = 5, 10, 20 and 50;
  depend on the limit       otherwise, and the limits at which the lower bound reads moves are
                            named.
Also reported at each limit, without a reading: the pairs kept and the entities of each arm; the
forged pairs in the raw output and those removed because the spender, or only the owner, is over
the limit; the pairs that forged pairs push out of the output and how many of them the owner
caused; the raw entities that hold several no_forged entities; the unresolved pairs in the raw
output. Those last pairs are what separates the two bounds at that limit.
These readings were fixed after the attribution artefacts of record at L = 10 on Arbitrum and
Optimism had been read, and before any count at another limit was computed. They are
descriptive; no test is made. They are therefore not independent of the data, and the artefact
says so.

Inputs: the Approval window on disk; account kinds and receipts from the caches of
`self_authorization.py` and `approval_attribution.py` (no request is sent); the attribution
artefact of the same window (required for the run of record).
Outputs: `results/limit_sensitivity_<chain>[_arbiscan]_w<from>-<to>[_PILOT].json`, with
`_VALIDATION_FAILED` appended when a check fails.
Checks: the four limits include ten; pair classes add up, no receipt is missing and every receipt
contains its record; at each limit the arms are nested, kept and dropped pairs add up to the
pairs of the arm, and the forged pairs kept or removed add up; at L = 10 the pair classes, record
kinds, arms, comparisons, forged-pair counts, effects and unresolved counts equal those of the
attribution artefact of the same window.
Failure modes (all loud): a missing account kind (KeyError from `account_status`); no completed
chunk (FileNotFoundError); a missing receipt or a disagreement at L = 10 fails validation.
Complexity: two passes over the window's logs, O(rows); then four clusterings of three arms,
O(pairs + nodes) each.
Limitations: as `approval_attribution.py` (account kinds at lookup time; records before the
window are not seen; `emitter_controlled` is not evidence of forgery). One limit for owners and
spenders together; the heuristic as published does not separate them. The four limits were fixed
before the runs, not a search for a limit at which a reading changes.
Dependencies: numpy, scipy; `self_authorization.py`, `approval_attribution.py`,
`account_status.py`.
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
import self_authorization as sa  # noqa: E402

ep, dr = sa.ep, sa.dr
REPO = sa.REPO
LIMITS = (5, 10, 20, 50)
RECORD_LIMIT = sa.DEGREE_CAP
NOT_DEPENDENT, DEPENDENT = "does not depend on the limit", "depends on the limit"
FORGED_KEYS = ("pairs", "kept_in_raw", "removed_because_the_spender_is_over_the_limit",
               "removed_because_only_the_owner_is_over_the_limit")
READINGS = {
    "at_each_limit": "as approval_attribution.py: lower bound raw_vs_no_forged, upper bound "
                     "raw_vs_owner_caused, the comparison rule of self_authorization.py, its verdict",
    "across_limits": {NOT_DEPENDENT: "the verdict is the same at L = 5, 10, 20 and 50",
                      DEPENDENT: "otherwise; the limits at which the lower bound reads moves are named"},
    "gate_g1": "fixed at L = 10 and not read again here",
    "fixed": "2026-11-23, after the attribution artefacts of record at L = 10 had been read, "
             "before any count at another limit was computed",
    "not_independent_of_the_data": "fixed after the attribution of record at the limit of ten "
                                   "had been read on both chains",
}


# ================================================================================================
# Pair classes (the steps of approval_attribution.run up to the arms)
# ================================================================================================
def pair_classes(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts_fn,
                 labels: str = "dune", workers: int = ep.DEFAULT_WORKERS,
                 limit_chunks: int | None = None, min_coverage: float = sa.DEFAULT_MIN_COVERAGE,
                 labels_dir: Path = dr.LABELS_DIR, log=print) -> dict:
    """Candidate pairs on one node numbering and their classes, as `approval_attribution.run`
    builds them. Returns ids (`o_ids`, `s_ids`, `n_nodes`), `codes` (aa.PAIR_CODE per pair) and
    the window, label, candidate, record and receipt counts. Nothing is written."""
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
    without_rows = 0
    for j, i in enumerate(need_idx.tolist()):
        if j not in by_pair:
            without_rows += 1
            codes[i] = aa.PAIR_CODE[aa.UNRESOLVED]
        else:
            codes[i] = aa.PAIR_CODE[aa.pair_class(by_pair[j])]
    return {
        "o_ids": cand["o_ids"], "s_ids": cand["s_ids"], "n_nodes": cand["n_nodes"], "codes": codes,
        "window": {"blocks": win["window"], "chunks_used": win["chunks_used"],
                   "chunks_completed_on_disk": win["chunks_completed_on_disk"],
                   "corpus_complete": win["corpus_complete"], "limited_to_chunks": limit_chunks},
        "labels": label_prov,
        "candidates": {"pairs": int(m), "addresses": cand["n_nodes"],
                       "with_a_positive_registry_record": int(has_a.sum()),
                       "without": int(len(need_idx)), "without_and_no_record_found": without_rows},
        "records": row_stats,
        "receipts": receipt_stats,
        "pairs": {c: int((codes == aa.PAIR_CODE[c]).sum()) for c in aa.PAIR_CLASSES},
    }


# ================================================================================================
# One limit
# ================================================================================================
def at_limit(o_ids: np.ndarray, s_ids: np.ndarray, n_nodes: int, codes: np.ndarray,
             cap: int) -> dict:
    """The three arms at limit `cap`, their comparisons and readings, and the counts that
    `approval_attribution.run` reports for the forged and unresolved pairs at its limit.
    O(pairs + nodes)."""
    forged = codes == aa.PAIR_CODE[aa.FORGED]
    owner_caused = codes == aa.PAIR_CODE[aa.OWNER_CAUSED]
    unresolved = codes == aa.PAIR_CODE[aa.UNRESOLVED]
    arms = {"raw": sa.heuristic(o_ids, s_ids, n_nodes, cap),
            "no_forged": sa.heuristic(o_ids[~forged], s_ids[~forged], n_nodes, cap),
            "owner_caused": sa.heuristic(o_ids[owner_caused], s_ids[owner_caused], n_nodes, cap)}
    comparisons = {name: sa.compare(arms[x], arms[y], n_nodes)
                   for name, (x, y) in aa.COMPARISONS.items()}

    outdeg, indeg = np.bincount(o_ids, minlength=n_nodes), np.bincount(s_ids, minlength=n_nodes)
    fo, fs = o_ids[forged], s_ids[forged]
    sp_over, ow_over = indeg[fs] > cap, outdeg[fo] > cap
    forged_block = {
        "pairs": int(forged.sum()),
        "kept_in_raw": int((~sp_over & ~ow_over).sum()),
        "removed_because_the_spender_is_over_the_limit": int(sp_over.sum()),
        "removed_because_only_the_owner_is_over_the_limit": int((~sp_over & ow_over).sum()),
    }

    pid = o_ids.astype(np.int64) * n_nodes + s_ids
    raw, nf = arms["raw"], arms["no_forged"]
    raw_kept = set((raw["ko"] * np.int64(n_nodes) + raw["ks"]).tolist())
    nf_kept = set((nf["ko"] * np.int64(n_nodes) + nf["ks"]).tolist())
    suppressed = nf_kept - raw_kept
    code_of = dict(zip(pid.tolist(), codes.tolist()))
    la, lb = raw["labels"], nf["labels"]
    in_both = (la >= 0) & (lb >= 0)
    joined = 0
    if in_both.any():
        label_pairs = np.unique(np.stack([la[in_both], lb[in_both]], axis=1), axis=0)
        _, inside = np.unique(label_pairs[:, 0], return_counts=True)
        joined = int((inside >= 2).sum())
    effects = {
        "pairs_removed_from_the_output_by_forged_pairs": len(suppressed),
        "of_which_owner_caused": sum(1 for p in suppressed
                                     if code_of[p] == aa.PAIR_CODE[aa.OWNER_CAUSED]),
        "raw_entities_holding_several_no_forged_entities": joined,
        "forged_pairs_in_the_raw_output": len(set(pid[forged].tolist()) & raw_kept),
    }
    unresolved_block = {"pairs": int(unresolved.sum()),
                        "in_the_raw_output": len(set(pid[unresolved].tolist()) & raw_kept)}
    lower = comparisons[aa.LOWER_BOUND]["reading"]
    upper = comparisons[aa.UPPER_BOUND]["reading"]
    return {"limit": int(cap), "arms": {name: a["summary"] for name, a in arms.items()},
            "comparisons": comparisons, "forged_pairs": forged_block, "effects": effects,
            "unresolved_pairs": unresolved_block, "reading_lower_bound": lower,
            "reading_upper_bound": upper, "verdict": sa.verdict(upper, lower)}


def across(per_limit: dict) -> dict:
    """The pre-fixed reading across the limits from the per-limit verdicts."""
    verdicts = {str(k): v["verdict"] for k, v in per_limit.items()}
    return {"verdicts": verdicts,
            "lower_bound_moves_at": [int(k) for k, v in per_limit.items()
                                     if v["reading_lower_bound"] == "moves"],
            "reading": NOT_DEPENDENT if len(set(verdicts.values())) == 1 else DEPENDENT}


def run(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts_fn,
        labels: str = "dune", workers: int = ep.DEFAULT_WORKERS, limit_chunks: int | None = None,
        min_coverage: float = sa.DEFAULT_MIN_COVERAGE, limits: tuple = LIMITS,
        labels_dir: Path = dr.LABELS_DIR, log=print) -> dict:
    """Pair classes once, then every limit. Nothing is written by this function."""
    t0 = time.time()
    pc = pair_classes(chain, chain_dir, results_dir, status_fn, receipts_fn, labels, workers,
                      limit_chunks, min_coverage, labels_dir, log)
    per_limit = {}
    for cap in sorted(set(int(x) for x in limits)):
        per_limit[cap] = at_limit(pc["o_ids"], pc["s_ids"], pc["n_nodes"], pc["codes"], cap)
        log(f"{chain}: limit {cap}: verdict {per_limit[cap]['verdict']}, "
            f"{per_limit[cap]['effects']['forged_pairs_in_the_raw_output']:,} forged pairs in the "
            f"raw output")
    return {
        "chain": chain,
        "question": "how do the attribution's findings change when the degree limit of the "
                    "self-authorization heuristic is 5, 20 or 50 instead of 10",
        "readings": READINGS, "limits": sorted(per_limit), "limit_of_record": RECORD_LIMIT,
        "window": pc["window"], "labels": pc["labels"], "candidates": pc["candidates"],
        "records": pc["records"], "receipts": pc["receipts"], "pairs": pc["pairs"],
        "at_limit": {str(k): v for k, v in per_limit.items()},
        "across_limits": across(per_limit),
        "seconds": round(time.time() - t0, 1),
    }


# ================================================================================================
# Validation, artefact
# ================================================================================================
def validate(result: dict, aa_artefact: dict | None, of_record: bool) -> dict:
    """Internal consistency at every limit, completeness of the cached inputs, and agreement at
    the limit of ten with the attribution artefact of the same window (required for the run of
    record)."""
    c, p, rows, rec = result["candidates"], result["pairs"], result["records"], result["receipts"]
    per = result["at_limit"]
    checks = {
        "limits_include_the_limit_of_record": str(RECORD_LIMIT) in per,
        "limits_are_those_of_the_plan": result["limits"] == list(LIMITS) or not of_record,
        "pair_classes_add_up": sum(p.values()) == c["pairs"],
        "every_pair_has_a_record": c["without_and_no_record_found"] == 0,
        "no_receipt_missing": rec["missing"] == 0 and rows["by_class"][aa.NO_RECEIPT] == 0
        and p[aa.INCOMPLETE] == 0,
        "every_receipt_contains_its_record": rows["receipt_does_not_contain_the_record"] == 0,
    }
    nested, added, forged_ok = True, True, True
    for v in per.values():
        n = {a: v["arms"][a]["pairs_between_active_eoas"] for a in v["arms"]}
        nested &= (n["owner_caused"] == p[aa.OWNER_CAUSED] <= n["no_forged"]
                   == c["pairs"] - p[aa.FORGED] <= n["raw"] == c["pairs"])
        added &= all(v["arms"][a]["pairs_kept"] + v["arms"][a]["pairs_dropped_by_limit"] == n[a]
                     for a in v["arms"])
        f = v["forged_pairs"]
        forged_ok &= (f["kept_in_raw"] + f["removed_because_the_spender_is_over_the_limit"]
                      + f["removed_because_only_the_owner_is_over_the_limit"] == p[aa.FORGED]
                      and f["kept_in_raw"] == v["effects"]["forged_pairs_in_the_raw_output"])
    checks.update({"arms_nested": bool(nested), "pairs_kept_within_candidates": bool(added),
                   "forged_pairs_add_up": bool(forged_ok)})
    if aa_artefact is None:
        checks["equal_to_the_attribution_at_the_limit_of_ten"] = not of_record
        agreement = "no attribution artefact for this window on disk"
    else:
        ten = per.get(str(RECORD_LIMIT))
        same = bool(ten is not None
                    and aa_artefact["window"]["blocks"] == result["window"]["blocks"]
                    and aa_artefact["degree_limit"] == RECORD_LIMIT
                    and aa_artefact["pairs"] == p
                    and aa_artefact["records"]["by_class"] == rows["by_class"]
                    and aa_artefact["arms"] == ten["arms"]
                    and aa_artefact["comparisons"] == ten["comparisons"]
                    and all(aa_artefact["forged_pairs"][k] == ten["forged_pairs"][k]
                            for k in FORGED_KEYS)
                    and aa_artefact["effects"] == ten["effects"]
                    and aa_artefact["unresolved_pairs"]["pairs"] == ten["unresolved_pairs"]["pairs"]
                    and aa_artefact["unresolved_pairs"]["in_the_raw_output"]
                    == ten["unresolved_pairs"]["in_the_raw_output"]
                    and aa_artefact["verdict"] == ten["verdict"])
        checks["equal_to_the_attribution_at_the_limit_of_ten"] = same
        agreement = "compared with the attribution artefact of the same window"
    return {"ok": all(checks.values()), "checks": checks, "attribution": agreement}


def manifest(chain_dir: Path) -> dict:
    base = aa.manifest(chain_dir)
    base["scripts_sha256"]["limit_sensitivity.py"] = hashlib.sha256(
        Path(__file__).read_bytes()).hexdigest()
    return base


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--cache-dir", default=str(HERE.parent / "data" / "receipts"))
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None,
                    help="use only the newest N completed chunks (always a pilot)")
    ap.add_argument("--min-coverage", type=float, default=sa.DEFAULT_MIN_COVERAGE)
    ap.add_argument("--of-record", action="store_true")
    a = ap.parse_args(argv)
    if a.of_record and a.limit_chunks:
        ap.error("--of-record and --limit-chunks exclude each other")
    chain_dir = Path(a.approvals_dir) / a.chain
    cache_path = Path(a.cache_dir) / f"{a.chain}.jsonl"

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    def receipts_fn(hashes):
        return aa.fetch_receipts(hashes, [], aa.receipt_call, cache_path, offline=True,
                                 log=lambda *_: None)

    result = run(a.chain, chain_dir, Path(a.results_dir), status_fn, receipts_fn, a.labels,
                 a.workers, a.limit_chunks, a.min_coverage)
    result["run_status"] = "of record" if a.of_record else "pilot"
    out_dir = Path(a.out_dir)
    aa_path = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"],
                                         not a.of_record, True)
    aa_artefact = json.loads(aa_path.read_text()) if aa_path.exists() else None
    result["validation"] = validate(result, aa_artefact, a.of_record)
    result["manifest"] = manifest(chain_dir)
    out = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], not a.of_record,
                                     result["validation"]["ok"], stem="limit_sensitivity")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    x = result["across_limits"]
    print(f"{a.chain} [{result['run_status']}] window {result['window']['blocks']}: validation "
          f"{'ok' if result['validation']['ok'] else 'FAILED'}; "
          + "; ".join(f"L={k}: {v}" for k, v in x["verdicts"].items())
          + f"; across limits: {x['reading']} -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
