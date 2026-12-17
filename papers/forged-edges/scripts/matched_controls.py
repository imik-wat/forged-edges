#!/usr/bin/env python3
"""The matched removal of E13 with controls of the same token, event and sender concentration (E19).

Design: `docs/EXPERIMENT_CONTROLS.md`, written and committed before the run of record. Post hoc, a
description and not a test.

Purpose
-------
E13 removes, instead of the forged pairs, as many other candidate pairs of the same classes of owner
out-degree and spender in-degree. This script repeats it for every subset of three further
attributes: T (the pair's token), S (how many owners the senders of its records name) and Z (the
control holds a zero-value Approval record of a registry token).

Inputs, all in the deposit: the pair list `pairs_<chain>.csv.gz` and the companion list
`pairs_<chain>_records.csv.gz` (`pair_records.py`) with their sidecars; the artefacts of record
`approval_attribution`, `deposit_order`. No address is read.
Output: `results/matched_controls_<chain>_w<from>-<to>.json` (counts and shares, no pseudonym).

Rules (design)
--------------
A cell is a stratum of E13 with the classes of the attributes of the variant. A cell with fewer other
pairs than forged ones is left out as a whole: its forged pairs stay in the candidate pairs, in the
observed removal as in the draws. Full: every cell covered. Partial: at least MIN_COVERAGE of the
forged pairs of the raw output covered. Otherwise not feasible, and no share is computed.

Checks: the digests of both lists; the two lists hold the same pairs; the class bits A and Z of the
main list agree with the records; every record of a forged pair is a zero-value registry record
sent by the named spender; the no-forged comparison and the raw output equal the attribution; M0
equals the design scheme of `deposit_order` (observed shares, p, medians, 95% quantiles, maxima,
readings, pairs brought back).
Failure modes: ControlsError for any of them; nothing is written.
Complexity: R heuristic runs per feasible variant, O(pairs) each.
Limitations: a pair has one token (the one with most records) and one concentration (the largest of
its senders); controls whose other token would match are not used.
Dependencies: numpy, scipy; `deposit_order`, `followup_checks`, `reference_checks`,
`self_authorization`.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import deposit_order as do  # noqa: E402
import followup_checks as fc  # noqa: E402
import reference_checks as rc  # noqa: E402
import self_authorization as sa  # noqa: E402

DESIGN = ROOT / "docs" / "EXPERIMENT_CONTROLS.md"
CHAINS = ("arbitrum-one", "optimism", "base")
DRAWS, SEED, P_LEVEL = rc.DRAWS, rc.SEED, rc.P_LEVEL
EDGES = fc.SCHEMES["design"]                  # classes 1, 2-10, above 10 (degrees and senders)
MIN_COVERAGE = 0.90                           # of the forged pairs of the raw output
VARIANTS = {"M0": "", "M1": "T", "M2": "S", "M3": "TS",
            "Z": "Z", "ZM1": "ZT", "ZM2": "ZS", "ZM3": "ZTS"}
QUANTILES = (0.025, 0.975)
FULL, PARTIAL, INFEASIBLE = "full", "partial", "not feasible"
EXCEEDS, NOT_EXCEEDS = "exceeds matched removal", "does not exceed"
RECORD_HEADER = ["owner", "spender", "token_id", "tx_sender_id", "registry", "zero", "records"]


class ControlsError(RuntimeError):
    """An input differs from its record or a reproduction fails."""


# ================================================================================================
# Inputs
# ================================================================================================
def read_lists(pairs_dir: Path, chain: str) -> dict:
    """The candidate pairs in the order of the main list and their records as arrays of codes.
    Token codes follow the sorted token pseudonyms."""
    meta, o, s, n, forged = do.read_list(pairs_dir, chain)
    text = gzip.decompress((Path(pairs_dir) / meta["file"]).read_bytes()).decode("ascii")
    pos, forms = {}, np.zeros(len(o), np.int64)
    for i, r in enumerate(csv.DictReader(io.StringIO(text, newline=""))):
        pos[(r["owner"], r["spender"])] = i
        forms[i] = int(r["record_forms"])
    del text
    side = json.loads((Path(pairs_dir) / f"pairs_{chain}_records.json").read_text())
    data = (Path(pairs_dir) / side["file"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != side["sha256"]:
        raise ControlsError(f"{side['file']} differs from its sidecar")
    if side["main_list"]["sha256"] != meta["sha256"]:
        raise ControlsError(f"{side['file']} belongs to another pair list")
    reader = csv.reader(io.StringIO(gzip.decompress(data).decode("ascii"), newline=""))
    if next(reader) != RECORD_HEADER:
        raise ControlsError(f"{side['file']}: unexpected header")
    m = side["rows"]
    pair, count = np.zeros(m, np.int64), np.zeros(m, np.int64)
    reg, zero, by_spender = (np.zeros(m, bool) for _ in range(3))
    tok, sen = [], []
    k = -1
    for k, r in enumerate(reader):
        pair[k] = pos[(r[0], r[1])]
        tok.append(r[2])
        sen.append(r[3])
        reg[k], zero[k], count[k] = r[4] == "1", r[5] == "1", int(r[6])
        by_spender[k] = r[3] == r[1]
    if k + 1 != m or int(count.sum()) != side["records"]:
        raise ControlsError(f"{side['file']}: rows or records differ from the sidecar")
    _, token = np.unique(np.asarray(tok), return_inverse=True)
    _, sender = np.unique(np.asarray(sen), return_inverse=True)
    return {"meta": meta, "side": side, "o": o, "s": s, "n": n, "forged": forged, "forms": forms,
            "pair": pair, "token": token, "sender": sender, "registry": reg, "zero": zero,
            "count": count, "sent_by_the_spender": by_spender}


def check_records(d: dict) -> None:
    m = len(d["o"])
    has = {k: np.zeros(m, bool) for k in ("any", "A", "Z")}
    has["any"][d["pair"]] = True
    has["A"][d["pair"][d["registry"] & ~d["zero"]]] = True
    has["Z"][d["pair"][d["registry"] & d["zero"]]] = True
    if not has["any"].all():
        raise ControlsError("a candidate pair has no record")
    if not (np.array_equal(has["A"], (d["forms"] & 1) > 0)
            and np.array_equal(has["Z"], (d["forms"] & 2) > 0)):
        raise ControlsError("the records and the class bits of the pair list differ")
    f = d["forged"][d["pair"]]
    if not (d["registry"] & d["zero"] & d["sent_by_the_spender"])[f].all():
        raise ControlsError("a forged pair has another kind of record")


# ================================================================================================
# Attributes
# ================================================================================================
def main_token(pair: np.ndarray, token: np.ndarray, count: np.ndarray, m: int) -> np.ndarray:
    """Token code with most records of every pair, the lowest code on a tie; -1 for a pair without
    a record among those given."""
    out = np.full(m, -1, np.int64)
    if not len(pair):
        return out
    k = np.stack([pair, token], axis=1)
    u, inv = np.unique(k, axis=0, return_inverse=True)
    total = np.bincount(inv.ravel(), weights=count, minlength=len(u)).astype(np.int64)
    order = np.lexsort((u[:, 1], -total, u[:, 0]))          # by pair, most records, lowest code
    p = u[order, 0]
    first = np.r_[True, p[1:] != p[:-1]]
    out[p[first]] = u[order, 1][first]
    return out


def sender_concentration(pair: np.ndarray, sender: np.ndarray, owner_of_pair: np.ndarray,
                         m: int) -> np.ndarray:
    """Per pair, the largest number of distinct owners named by one of the senders of its records."""
    u = np.unique(np.stack([sender, owner_of_pair[pair]], axis=1), axis=0)
    owners = np.bincount(u[:, 0], minlength=int(sender.max()) + 1)
    out = np.zeros(m, np.int64)
    np.maximum.at(out, pair, owners[sender])
    return out


def attributes(d: dict) -> dict:
    m = len(d["o"])
    z = d["registry"] & d["zero"]
    has_z = np.zeros(m, bool)
    has_z[d["pair"][z]] = True
    return {"stratum": fc.strata(d["o"], d["s"], d["n"], EDGES),
            "token": main_token(d["pair"], d["token"], d["count"], m),
            "zero_token": main_token(d["pair"][z], d["token"][z], d["count"][z], m),
            "has_zero": has_z,
            "concentration": fc.classes(sender_concentration(d["pair"], d["sender"], d["o"], m),
                                        EDGES)}


def cells_of(a: dict, code: str) -> tuple[np.ndarray, np.ndarray]:
    """(cell of every pair, pairs that may serve as controls) for the attributes in `code`. Cells
    are numbered in ascending order of stratum, token and sender class."""
    tok = (a["zero_token"] if "Z" in code else a["token"]) if "T" in code else 0 * a["stratum"]
    con = a["concentration"] if "S" in code else 0 * a["stratum"]
    k = np.stack([a["stratum"], tok, con], axis=1)
    _, cell = np.unique(k, axis=0, return_inverse=True)
    return cell.ravel(), a["has_zero"] if "Z" in code else np.ones(len(cell.ravel()), bool)


# ================================================================================================
# One variant
# ================================================================================================
def variant(code: str, a: dict, o, s, n, forged, kept, raw_h, draws: int = DRAWS, seed: int = SEED,
            min_coverage: float = MIN_COVERAGE, log=print) -> dict:
    t0 = time.time()
    cell, allowed = cells_of(a, code)
    size = int(cell.max()) + 1
    need = np.bincount(cell[forged], minlength=size)
    have = np.bincount(cell[~forged & allowed], minlength=size)
    used = np.flatnonzero(need)
    covered = [int(c) for c in used if have[c] >= need[c]]
    small = [int(c) for c in used if have[c] < need[c]]
    target = forged & np.isin(cell, covered)
    n_kept = int((forged & kept).sum())
    share_kept = int((target & kept).sum()) / n_kept if n_kept else 0.0
    status = FULL if not small else PARTIAL if share_kept >= min_coverage else INFEASIBLE
    out = {"attributes": code, "status": status, "cells": len(used), "cells_too_small": len(small),
           "small_cells": [{"forged": int(need[c]), "other": int(have[c]),
                            "stratum": int(a["stratum"][cell == c][0])} for c in small],
           "forged_pairs": int(forged.sum()), "forged_pairs_covered": int(target.sum()),
           "forged_pairs_in_the_raw_output": n_kept,
           "forged_pairs_in_the_raw_output_covered": int((target & kept).sum()),
           "share_covered": int(target.sum()) / int(forged.sum()),
           "share_covered_in_the_raw_output": share_kept,
           "smallest_ratio_of_other_to_forged": (min(float(have[c] / need[c]) for c in covered)
                                                 if covered else None)}
    if status == INFEASIBLE:
        return out
    observed = sa.compare(raw_h, sa.heuristic(o[~target], s[~target], n), n)
    obs = rc.shares_of(observed)
    pools = [(np.flatnonzero(~forged & allowed & (cell == c)), int(need[c])) for c in covered]
    rng = np.random.default_rng(seed)
    vals, back, readings = [], [], Counter()
    for r in range(draws):
        drop = np.concatenate([rng.choice(p, size=c, replace=False) for p, c in pools])
        keep = np.ones(len(o), bool)
        keep[drop] = False
        c = sa.compare(raw_h, sa.heuristic(o[keep], s[keep], n), n)
        vals.append(rc.shares_of(c))
        back.append(int(c["pairs_only_in_second"]))
        readings[c["reading"]] += 1
        if r % 250 == 0:
            log(f"  {code or 'degrees only'}: draw {r:,} of {draws:,}, {time.time() - t0:.0f}s")
    v = np.asarray(vals, float)
    per = {}
    for i, name in enumerate(rc.SHARE_NAMES):
        p = (1 + int((v[:, i] >= obs[i]).sum())) / (draws + 1)
        lo, hi = np.quantile(v[:, i], QUANTILES)
        per[name] = {"observed": obs[i], "null_median": float(np.median(v[:, i])),
                     "null_q025": float(lo), "null_q975": float(hi),
                     "null_q95": float(np.quantile(v[:, i], 0.95)), "null_max": float(v[:, i].max()),
                     "p": p, "reading": EXCEEDS if p <= P_LEVEL else NOT_EXCEEDS}
    return out | {"draws": draws, "seed": seed, "observed_comparison": observed, "by_share": per,
                  "null_readings": dict(readings), "brought_back_median": float(np.median(back)),
                  "seconds": round(time.time() - t0, 1)}


def check_m0(m0: dict, deposit: dict) -> None:
    """M0 must equal the design scheme drawn in the order of the released list."""
    ref = deposit["schemes"]["design"]
    if m0["status"] != FULL or (m0["draws"], m0["seed"]) != (ref["draws"], ref["seed"]):
        raise ControlsError("M0 is not the design scheme")
    for name in rc.SHARE_NAMES:
        for k in ("observed", "p", "null_median", "null_q95", "null_max"):
            if m0["by_share"][name][k] != ref["by_share"][name][k]:
                raise ControlsError(f"M0: {name}.{k} differs from the deposit order artefact")
    if m0["null_readings"] != ref["null_readings"] \
            or m0["brought_back_median"] != ref["brought_back"]["median"]:
        raise ControlsError("M0: the draws differ from the deposit order artefact")


def address_reading(variants: dict) -> dict:
    """Reading 1 of the design: under which variants the address share exceeds."""
    read = {k: v for k, v in variants.items() if v["status"] != INFEASIBLE}
    holds = [k for k, v in read.items() if v["by_share"]["addresses"]["reading"] == EXCEEDS]
    return {"holds_under": holds, "does_not_hold_under": [k for k in read if k not in holds],
            "not_feasible": [k for k in variants if k not in read]}


def run(d: dict, attribution: dict, deposit: dict | None, draws: int = DRAWS, seed: int = SEED,
        log=print) -> dict:
    check_records(d)
    o, s, n, forged = d["o"], d["s"], d["n"], d["forged"]
    raw_h = sa.heuristic(o, s, n)
    observed = sa.compare(raw_h, sa.heuristic(o[~forged], s[~forged], n), n)
    if observed != attribution["comparisons"]["raw_vs_no_forged"] \
            or raw_h["summary"] != attribution["arms"]["raw"]:
        raise ControlsError("the outputs do not reproduce the attribution")
    kept = fc.kept_in_raw(o, s, n)
    a = attributes(d)
    out = {}
    for name, code in VARIANTS.items():
        log(f"variant {name}")
        out[name] = variant(code, a, o, s, n, forged, kept, raw_h, draws, seed, log=log)
    if deposit is not None:
        check_m0(out["M0"], deposit)
    con = a["concentration"]
    counts = {"forged_pairs_by_sender_class": np.bincount(con[forged], minlength=3).tolist(),
              "other_pairs_by_sender_class": np.bincount(con[~forged], minlength=3).tolist(),
              "other_pairs_with_a_zero_registry_record": int((a["has_zero"] & ~forged).sum())}
    return {"no_forged_comparison": observed, "attributes": counts, "variants": out,
            "address_share": address_reading(out),
            "other_shares_that_exceed": [f"{k}.{x}" for k, v in out.items() if "by_share" in v
                                         for x in ("pairs", "entities")
                                         if v["by_share"][x]["reading"] == EXCEEDS]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--pairs-dir", default=str(rc.PAIRS_DIR))
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    ap.add_argument("--out-dir", default=None, help="default: --results-dir")
    a = ap.parse_args(argv)
    t0 = time.time()
    results = Path(a.results_dir)
    paths = {k: rc.find_artefact(results, k, a.chain) for k in ("approval_attribution", "deposit_order")}
    for k, p in paths.items():
        if p is None:
            raise FileNotFoundError(f"no {k} artefact of record for {a.chain}")
    d = read_lists(Path(a.pairs_dir), a.chain)
    result = {"chain": a.chain, "what": __doc__.split("\n")[0], "design": "docs/EXPERIMENT_CONTROLS.md",
              "window": d["meta"]["window"], "run_status": "of record", "validation": {"ok": True},
              "degree_limit": sa.DEGREE_CAP, "minimum_coverage": MIN_COVERAGE}
    result.update(run(d, json.loads(paths["approval_attribution"].read_text()),
                      json.loads(paths["deposit_order"].read_text()),
                      log=lambda m: print(m, flush=True)))
    result["manifest"] = {
        "lists": {x["file"]: x["sha256"] for x in (d["meta"], d["side"])},
        "records": {k: d["side"][k] for k in ("rows", "records", "tokens", "transaction_senders",
                                              "senders")},
        "inputs": {p.name: rc.pf.sha256_file(p) for p in paths.values()},
        "design_sha256": rc.pf.sha256_file(DESIGN) if DESIGN.exists() else None,
        "code_sha256": {p: rc.pf.sha256_file(HERE / p) for p in
                        ("matched_controls.py", "deposit_order.py", "followup_checks.py",
                         "reference_checks.py", "self_authorization.py")},
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    result["seconds"] = round(time.time() - t0, 1)
    w = d["meta"]["window"]
    out = Path(a.out_dir or results) / f"matched_controls_{a.chain}_w{w[0]}-{w[1]}.json"
    out.write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: address share {result['address_share']} -> {out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
