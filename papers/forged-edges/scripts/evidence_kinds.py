#!/usr/bin/env python3
"""Evidence behind the restricted heuristic of record: two checks that the formal note asks for.

Purpose
-------
`docs/formal_core.tex` (the formal note on evidence, 2026-11-24) shows two places
where the implemented restricted heuristic can differ from its formal statement:

  W1  `allowance_spent` can be met by a stranger (Proposition 3 of the note): it trusts a positive
      outflow of the owner's tokens in the next log, which need not come from the spender that
      the record names. This script counts the owner-caused pairs (classes of E8, `primary`) whose
      only evidence is `allowance_spent`, and compares the restricted heuristic of record with the
      one that drops them (the rule E- of the note).
  W2  R1 (permit signatures) was asked only of the records of unresolved pairs. This script also
      asks it of every record of every forged pair. If no forged pair holds a record with a
      verified permit, the implemented pair set equals the uniform set P_E of the note on the
      data of record (Remark 2 of the note), and the note's invariance theorem applies to it.

Readings, fixed on 2026-11-24 before any count of either check
--------------------------------------------------------------
  W1  a description, no threshold: the pairs that rest only on `allowance_spent`, how many are in
      the raw output and in the restricted output, and the comparison of the restricted outputs
      with and without them (shares and the moves / small / barely label of
      `self_authorization.compare`, reported as a description).
  W2  "the implementation equals the uniform rule on the data of record" if no forged pair holds
      a record with a verified permit; otherwise "the implementation differs from the uniform rule
      on N forged pairs", with the comparison of the two restricted outputs.

Inputs: the Approval corpus (`data/raw/hypersync_approvals/<chain>/`), account kinds, receipts and
transaction bodies from the caches of the runs of record (offline; a missing entry fails
validation), and state calls (`DOMAIN_SEPARATOR()`, `nonces(owner)` at block b-1) from the cache
of E8. The permit candidates of forged records were never asked before, so their state calls are
fetched from the state endpoints of `defence_baselines.py` unless `--offline`.
Output: `results/evidence_kinds_<chain>_w<from>-<to>.json`.
Validation: the E8 classes recomputed here (old and primary) equal the E8 artefact of the same
window; no receipt, body or state call is missing.
Side effects: appends new state calls to `data/calls/<chain>.jsonl`. Network only for those.
Complexity: one scan of the Approval corpus (minutes), then linear in the records asked.
Limitations: inherits every limit of E8 (R1 is sufficient, not necessary evidence; R3 sees only
transactions sent to the owner).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import defence_baselines as db  # noqa: E402
import self_authorization as sa  # noqa: E402
import undecided_pairs as up  # noqa: E402

ep, dr = sa.ep, sa.dr
REPO = sa.REPO
NOTE = HERE.parent / "docs" / "formal_core.tex"
OWNER_SIGNED, OWNER_CODE = up.OWNER_SIGNED, up.OWNER_CODE
SPENT_ONLY = frozenset({aa.ALLOWANCE_SPENT})
W2_EQUAL = "the implementation equals the uniform rule on the data of record"


# ================================================================================================
# Pure parts
# ================================================================================================
def pair_evidence(rows: list[dict]) -> dict[int, set]:
    """Evidence kinds of each pair with records (keyed by the record's `pair`, an index into
    `need_idx`): `owner_sent` and `allowance_spent` from the record's class, `owner_signed` and
    `owner_code` from the flags R1 and R3. Kinds without evidence are not listed."""
    out: dict[int, set] = {}
    for r in rows:
        kinds = out.setdefault(r["pair"], set())
        if r["class"] in (aa.OWNER_SENT, aa.ALLOWANCE_SPENT):
            kinds.add(r["class"])
        if r.get("r1"):
            kinds.add(OWNER_SIGNED)
        if r.get("r3"):
            kinds.add(OWNER_CODE)
    return out


def spent_only_mask(evidence: dict[int, set], need_idx: np.ndarray, codes: np.ndarray) -> np.ndarray:
    """Pairs (over all candidates) that are owner-caused in `codes` and whose only evidence is
    `allowance_spent`. A pair with a positive registry record is not in `need_idx`, has
    E_pos, and is never in the mask."""
    mask = np.zeros(len(codes), bool)
    oc = aa.PAIR_CODE[aa.OWNER_CAUSED]
    for j, kinds in evidence.items():
        i = int(need_idx[j])
        if codes[i] == oc and kinds == SPENT_ONLY:
            mask[i] = True
    return mask


def verify_candidates(cands: list[tuple], answers: dict) -> list[bool]:
    """For each (record, permit candidate): does its signature recover to the owner with the
    domain separator and nonce that the record's token returned at b-1 (as E8)?"""
    out = []
    for r, c in cands:
        ds = answers.get((r["token"], up.DOMAIN_SEPARATOR_DATA, r["block"] - 1))
        ds_b = bytes.fromhex(ds[2:]) if db.is_word(ds) else None
        n0 = None
        if c["form"] == "eip2612":
            nv = answers.get((r["token"], up.nonces_data(r["owner"]), r["block"] - 1))
            n0 = int(nv, 16) if db.is_word(nv) else None
        out.append(bool(up.verify_permit(c, r["owner"], r["spender"], ds_b, n0)))
    return out


def state_points(cands: list[tuple]) -> list[tuple]:
    return sorted({(r["token"], up.DOMAIN_SEPARATOR_DATA, r["block"] - 1) for r, _ in cands}
                  | {(r["token"], up.nonces_data(r["owner"]), r["block"] - 1)
                     for r, c in cands if c["form"] == "eip2612"})


def in_output(o_ids, s_ids, n_nodes, mask: np.ndarray, arm: dict) -> int:
    """How many pairs of `mask` are kept pairs of `arm`."""
    pid = o_ids[mask].astype(np.int64) * n_nodes + s_ids[mask]
    return int(np.isin(pid, arm["ko"] * np.int64(n_nodes) + arm["ks"]).sum())


# ================================================================================================
# Run
# ================================================================================================
def run(chain, chain_dir, results_dir, status_fn, receipts_fn, bodies_fn, calls_fn, labels,
        workers, min_coverage, labels_dir, log=print) -> dict:
    t0 = time.time()
    b = up.build(chain, chain_dir, results_dir, status_fn, receipts_fn, labels, workers, None,
                 min_coverage, labels_dir, log)
    o_ids, s_ids, n_nodes, codes, rows, need_idx = (b["o_ids"], b["s_ids"], b["n_nodes"],
                                                    b["codes"], b["rows"], b["need_idx"])
    m = len(codes)
    U, F = aa.PAIR_CODE[aa.UNRESOLVED], aa.PAIR_CODE[aa.FORGED]
    asked = [r for r in rows if codes[need_idx[r["pair"]]] in (U, F)]
    hashes = sorted({r["tx"] for r in asked})
    expected = {h: b["receipts"][h]["receipt"]["from"] for h in hashes if h in b["receipts"]}
    bodies, body_stats = bodies_fn(hashes, expected)

    cands_u, cands_f = [], []
    for r in asked:
        if r["tx"] not in bodies:
            continue
        target = cands_u if codes[need_idx[r["pair"]]] == U else cands_f
        for c in up.find_permits(bodies[r["tx"]]["input"], r["owner"], r["spender"]):
            target.append((r, c))
    answers, call_stats = calls_fn(state_points(cands_u + cands_f))
    ok_u = verify_candidates(cands_u, answers)
    ok_f = verify_candidates(cands_f, answers)
    permit_ok = {id(r): True for (r, _), ok in zip(cands_u, ok_u) if ok}
    up.record_flags(rows, codes, need_idx, bodies, permit_ok)
    primary = up.classes_after(m, codes, rows, need_idx)
    oc = aa.PAIR_CODE[aa.OWNER_CAUSED]
    restricted = primary == oc

    # --- W2: forged pairs that hold a verified permit -------------------------------------------
    forged_with_permit = np.zeros(m, bool)
    for (r, _), ok in zip(cands_f, ok_f):
        if ok:
            forged_with_permit[need_idx[r["pair"]]] = True
    forged_with_permit &= primary == F
    uniform = restricted | forged_with_permit
    raw = sa.heuristic(o_ids, s_ids, n_nodes)
    arm_record = sa.heuristic(o_ids[restricted], s_ids[restricted], n_nodes)
    n_fp = int(forged_with_permit.sum())
    w2 = {"forged_pairs": int((primary == F).sum()),
          "forged_records_asked": sum(1 for r in asked if codes[need_idx[r["pair"]]] == F),
          "permit_candidates": len(cands_f),
          "permits_verified": int(sum(ok_f)),
          "forged_pairs_with_a_verified_permit": n_fp,
          "of_which_in_the_raw_output": in_output(o_ids, s_ids, n_nodes, forged_with_permit, raw),
          "reading": W2_EQUAL if n_fp == 0 else
          f"the implementation differs from the uniform rule on {n_fp} forged pairs"}
    if n_fp:
        arm_uniform = sa.heuristic(o_ids[uniform], s_ids[uniform], n_nodes)
        w2["record_vs_uniform"] = sa.compare(arm_record, arm_uniform, n_nodes)

    # --- W1: pairs that rest only on allowance_spent ---------------------------------------------
    evidence = pair_evidence(rows)
    spent = spent_only_mask(evidence, need_idx, primary)
    minus = restricted & ~spent
    arm_minus = sa.heuristic(o_ids[minus], s_ids[minus], n_nodes)
    kinds_of_records = Counter(r["class"] for r in rows)
    spent_rows = [r for r in rows if r["class"] == aa.ALLOWANCE_SPENT]
    w1 = {"records_with_allowance_spent": int(kinds_of_records.get(aa.ALLOWANCE_SPENT, 0)),
          # a description added 2026-11-24, before any run: a
          # record whose transaction its own spender sent is, for a spender without code, the
          # spender's own transferFrom using up an allowance the owner gave it
          "records_with_allowance_spent_sent_by_their_spender": sum(
              1 for r in spent_rows
              if b["receipts"].get(r["tx"], {}).get("receipt", {}).get("from") == r["spender"]),
          "pairs_with_an_allowance_spent_record": sum(1 for k in evidence.values()
                                                       if aa.ALLOWANCE_SPENT in k),
          "pairs_resting_only_on_allowance_spent": int(spent.sum()),
          "of_which_in_the_raw_output": in_output(o_ids, s_ids, n_nodes, spent, raw),
          "of_which_in_the_restricted_output": in_output(o_ids, s_ids, n_nodes, spent, arm_record),
          "record_vs_without_allowance_spent": sa.compare(arm_record, arm_minus, n_nodes)}
    return {"chain": chain, "question": "formal_core.tex W1 and W2: is the restricted heuristic of "
            "record the one its formal statement describes?",
            "readings_fixed": {"W1": "a description, no threshold", "W2": W2_EQUAL + " if no forged "
                               "pair holds a record with a verified permit", "fixed": "2026-11-24, "
                               "before any count of either check"},
            "window": b["window"], "labels": b["labels"], "candidates": b["candidates"],
            "records": b["records"], "receipts": {k: v for k, v in b["receipt_stats"].items()
                                                  if k != "audit"},
            "transactions": {k: v for k, v in body_stats.items() if k != "audit"},
            "state_calls": call_stats,
            "classes": {"old": up.class_counts(codes), "primary": up.class_counts(primary)},
            "W1": w1, "W2": w2, "seconds": round(time.time() - t0, 1)}


def validate(result: dict, e8: dict | None) -> dict:
    checks = {"no_receipt_missing": result["receipts"].get("missing", 0) == 0,
              "no_body_missing": result["transactions"].get("missing", 0) == 0,
              "no_state_call_missing": result["state_calls"].get("missing", 0) == 0,
              "e8_artefact_found": e8 is not None}
    if e8 is not None:
        checks["old_classes_equal_e8"] = result["classes"]["old"] == e8["pairs"]["old"]
        checks["primary_classes_equal_e8"] = result["classes"]["primary"] == e8["pairs"]["primary"]
        checks["window_equals_e8"] = result["window"]["blocks"] == e8["window"]["blocks"]
    return {"ok": all(checks.values()), "checks": {k: bool(v) for k, v in checks.items()}}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
    ap.add_argument("--offline", action="store_true", help="state calls from the cache only")
    a = ap.parse_args(argv)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    chain_dir = Path(a.approvals_dir) / a.chain
    cache = Path(a.cache_dir)
    state_eps = [up.Endpoint(e.url, e.batch, e.pace if e.pace is not None else db.PACE_SECONDS,
                             e.from_block) for e in db.flat_endpoints(db.STATE_ENDPOINTS[a.chain])]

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
        return up.fetch_calls(points, state_eps, up.rpc_call, db.CANARY[a.chain],
                              cache / "calls" / f"{a.chain}.jsonl", a.offline)

    result = run(a.chain, chain_dir, Path(a.results_dir), status_fn, receipts_fn, bodies_fn,
                 calls_fn, a.labels, a.workers, a.min_coverage, dr.LABELS_DIR)
    out_dir = Path(a.out_dir)
    e8_path = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], False, True,
                                         stem="undecided_pairs")
    e8 = json.loads(e8_path.read_text()) if e8_path.exists() else None
    result["run_status"] = "of record"
    result["validation"] = validate(result, e8)
    result["manifest"] = {"script_sha256": _sha256(Path(__file__)),
                          "note": NOTE.name, "note_sha256": _sha256(NOTE),
                          "e8_artefact": e8_path.name,
                          "e8_artefact_sha256": _sha256(e8_path) if e8 is not None else None,
                          "started_utc": started,
                          "ended_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], False,
                                     result["validation"]["ok"], stem="evidence_kinds")
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{a.chain}: W1 {result['W1']['pairs_resting_only_on_allowance_spent']} pairs rest only on "
          f"allowance_spent ({result['W1']['of_which_in_the_restricted_output']} in the restricted "
          f"output); W2 {result['W2']['reading']}; validation "
          f"{'ok' if result['validation']['ok'] else 'FAILED'} -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
