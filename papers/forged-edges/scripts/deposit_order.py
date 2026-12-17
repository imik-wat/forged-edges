#!/usr/bin/env python3
"""The matched removal of E13 and E17 in the order of the released pair lists (post hoc).

Purpose
-------
The draws of the matched removal (`reference_checks.null_comparison`, and
`followup_checks.scheme_draws` for the class schemes of E17) pick pairs by their position within a
stratum, so their p-values depend on the order of the candidate pairs. The runs of record use the
order of the private frame (`pair_frame.py`), which follows the real addresses and so cannot be
released: an order by address would undo the pseudonyms. This script repeats every scheme of E17
(the design scheme of E13 included) with the seed and number of draws of record, in the order of
the released list `pairs_<chain>.csv.gz` (rows sorted by owner and spender pseudonym), so that a
reader with the deposit alone obtains every number it reports. It changes no number of record.

What must agree with the record, whatever the order
---------------------------------------------------
The candidate pairs, the forged pairs and the raw output (`approval_attribution` artefact); the
observed shares of the forged removal (the E13 artefact); for every scheme, its feasibility and
its forged pairs by stratum (the E17 artefact); the pairs the forged removal brings back and the
entities it touches. The records must be runs of record that used the fine strata (E13) and the
same draws and seed in every scheme (E17), and where a record names the released list (Arbitrum
One and Optimism), its SHA-256 must be the list's. Any difference raises and nothing is written. The p-values, null medians and
readings of the draws are reported beside those of record, with the schemes and shares whose
reading differs between the two orders.

Inputs: `pairs_<chain>.csv.gz` and its sidecar (default: the release directory; in the deposit,
the directory given by `--pairs-dir`); `results/approval_attribution_<chain>_w0-*.json`,
`results/reference_<chain>_w0-*.json`, `results/followup_<chain>_w0-*.json`.
Output: `results/deposit_order_<chain>_w<window>.json` (counts and shares only; no pseudonym).
Failure modes: DepositOrderError for any check above; a list whose SHA-256 differs from its
sidecar.
Complexity: six schemes of DRAWS draws, each one run of the heuristic, O(pairs) per draw.
Limitations: a third order would give a third set of draws; the reading of a share whose p is
near the level can depend on the order, which the output states.
Dependencies: numpy, scipy; `followup_checks`, `reference_checks`, `self_authorization`.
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
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import followup_checks as fc  # noqa: E402
import reference_checks as rc  # noqa: E402
import self_authorization as sa  # noqa: E402

CHAINS = rc.CHAINS
FORGED = fc.FORGED
ORDER = "rows of the released list (sorted by owner pseudonym, then spender pseudonym)"
SUMMARY_KEYS = ("feasible", "draws", "seed", "null_readings", "by_share", "brought_back",
                "entities_touched")


class DepositOrderError(RuntimeError):
    """An order-free quantity differs from its record."""


def read_list(pairs_dir: Path, chain: str) -> tuple[dict, np.ndarray, np.ndarray, int, np.ndarray]:
    """(sidecar, owner ids, spender ids, number of addresses, forged mask), in the list's order.
    Ids number the pseudonyms in sorted order."""
    meta = json.loads((Path(pairs_dir) / f"pairs_{chain}.json").read_text())
    data = (Path(pairs_dir) / meta["file"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise DepositOrderError(f"{meta['file']} differs from its sidecar")
    reader = csv.reader(io.StringIO(gzip.decompress(data).decode("ascii"), newline=""))
    header = next(reader)
    k = header.index("class")
    owners, spenders, cls = [], [], []
    for r in reader:
        owners.append(r[0])
        spenders.append(r[1])
        cls.append(r[k])
    names = sorted(set(owners) | set(spenders))
    idx = {p: i for i, p in enumerate(names)}
    o = np.fromiter((idx[p] for p in owners), np.int64, len(owners))
    s = np.fromiter((idx[p] for p in spenders), np.int64, len(spenders))
    if len(o) != meta["rows"] or len(names) != meta["n_nodes"]:
        raise DepositOrderError(f"{meta['file']}: rows or addresses differ from the sidecar")
    return meta, o, s, len(names), np.asarray(cls) == FORGED


def summary_of(res: dict) -> dict:
    """A scheme's result without the per-draw lists."""
    out = {k: res[k] for k in ("edges", "classes", "forged_pairs_by_stratum")}
    out.update({k: res[k] for k in SUMMARY_KEYS if k in res})
    return out


def compare_orders(mine: dict, record: dict) -> dict:
    """Per feasible scheme and share: p and reading in each order, and whether the reading
    differs."""
    out, differ = {}, []
    for name, res in mine.items():
        rec = record[name]
        if not res["feasible"]:
            continue
        out[name] = {}
        for share in fc.SHARE_NAMES:
            a, b = res["by_share"][share], rec["by_share"][share]
            out[name][share] = {"p_list_order": a["p"], "p_frame_order": b["p"],
                                "reading_list_order": a["reading"],
                                "reading_frame_order": b["reading"]}
            if a["reading"] != b["reading"]:
                differ.append(f"{name}.{share}")
    return {"by_scheme": out, "readings_that_differ": differ}


def run(o: np.ndarray, s: np.ndarray, n: int, forged: np.ndarray, attribution: dict,
        reference: dict, followup: dict, draws: int = fc.DRAWS, seed: int = fc.SEED,
        schemes: dict = fc.SCHEMES, log=print) -> dict:
    raw_h = sa.heuristic(o, s, n)
    h_nf = sa.heuristic(o[~forged], s[~forged], n)
    observed = sa.compare(raw_h, h_nf, n)
    if observed != attribution["comparisons"]["raw_vs_no_forged"]:
        raise DepositOrderError("the no-forged comparison differs from the attribution")
    if raw_h["summary"] != attribution["arms"]["raw"]:
        raise DepositOrderError("the raw output differs from the attribution")
    if rc.shares_of(observed) != [reference["null"]["by_share"][k]["observed"]
                                  for k in fc.SHARE_NAMES]:
        raise DepositOrderError("the observed shares differ from E13")
    if (draws, seed) != (reference["null"]["draws"], reference["null"]["seed"]):
        raise DepositOrderError("draws or seed differ from the record")
    if reference["null"]["stratification"] != "fine":
        raise DepositOrderError("the E13 record did not use the fine strata")
    kept = fc.kept_in_raw(o, s, n)
    fidx = np.flatnonzero(forged)
    removal = {"brought_back": int(observed["pairs_only_in_second"]),
               "output_pairs_removed": int(kept[fidx].sum()),
               "entities_touched": fc.touched(raw_h, o, fidx, kept)}
    if removal != followup["strata"]["forged_removal"]:
        raise DepositOrderError("the forged removal differs from E17")
    mine = {}
    for name, edges in schemes.items():
        rec = followup["strata"]["schemes"][name]
        if list(edges) != rec["edges"]:
            raise DepositOrderError(f"scheme {name}: edges differ from E17")
        if rec["feasible"] and (rec["draws"], rec["seed"]) != (draws, seed):
            raise DepositOrderError(f"scheme {name}: draws or seed of E17 differ")
        if name == "design" and rec.get("reproduces_e13") is not True:
            raise DepositOrderError("the design scheme of E17 did not reproduce E13")
        log(f"scheme {name}")
        res = fc.scheme_draws(o, s, n, forged, raw_h, observed, edges, kept, draws, seed, log)
        if res["forged_pairs_by_stratum"] != rec["forged_pairs_by_stratum"]:
            raise DepositOrderError(f"scheme {name}: forged pairs by stratum differ from E17")
        if res["feasible"] != rec["feasible"]:
            raise DepositOrderError(f"scheme {name}: feasibility differs from E17")
        if res["feasible"]:
            for share in fc.SHARE_NAMES:
                if res["by_share"][share]["observed"] != rec["by_share"][share]["observed"]:
                    raise DepositOrderError(f"scheme {name}: observed {share} differs from E17")
        mine[name] = summary_of(res)
    design = mine["design"]
    e13 = {"p": {k: design["by_share"][k]["p"] for k in fc.SHARE_NAMES},
           "p_of_record": {k: reference["null"]["by_share"][k]["p"] for k in fc.SHARE_NAMES},
           "stratification_of_record": reference["null"]["stratification"]}
    return {"order": ORDER, "degree_limit": sa.DEGREE_CAP, "no_forged_comparison": observed,
            "forged_removal": removal, "schemes": mine, "e13_design_scheme": e13,
            "against_the_frame_order": compare_orders(mine, followup["strata"]["schemes"])}


def list_digests_of_record(records: dict) -> set[str]:
    """SHA-256 of the released list as the records name it (E13 `poisoning.source`, E17
    `related.source`; absent on Base, where neither read the list)."""
    out = set()
    for src in ((records["reference"].get("poisoning") or {}).get("source"),
                (records["followup"].get("related") or {}).get("source")):
        if isinstance(src, dict) and "sha256" in src:
            out.add(src["sha256"])
    return out


def check_inputs(paths: dict, records: dict, meta: dict) -> None:
    """Runs of record only, and the list the records name."""
    for k, path in paths.items():
        if "_DEV" in path.name or records[k].get("run_status") != "of record":
            raise DepositOrderError(f"{path.name} is not a run of record")
    named = list_digests_of_record(records)
    if named and named != {meta["sha256"]}:
        raise DepositOrderError("the list differs from the one the records name")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--pairs-dir", default=str(rc.PAIRS_DIR))
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    ap.add_argument("--out-dir", default=None, help="default: --results-dir")
    a = ap.parse_args(argv)
    t0 = time.time()
    results_dir = Path(a.results_dir)
    paths = {k: rc.find_artefact(results_dir, k, a.chain)
             for k in ("approval_attribution", "reference", "followup")}
    for k, p in paths.items():
        if p is None:
            raise FileNotFoundError(f"no {k} artefact of record for {a.chain}")
    rec = {k: json.loads(p.read_text()) for k, p in paths.items()}
    meta, o, s, n, forged = read_list(Path(a.pairs_dir), a.chain)
    check_inputs(paths, rec, meta)
    if meta["window"] != rec["followup"]["window"]["blocks"]:
        raise DepositOrderError("the list's window differs from E17")
    result = {"chain": a.chain, "window": meta["window"], "what": __doc__.split("\n")[0],
              "status": "post hoc; the numbers of record are those of the frame order"}
    result.update(run(o, s, n, forged, rec["approval_attribution"], rec["reference"],
                      rec["followup"]))
    result["manifest"] = {
        "pairs_list": {"file": meta["file"], "sha256": meta["sha256"]},
        "inputs": {p.name: rc.pf.sha256_file(p) for p in paths.values()},
        "code_sha256": {p: rc.pf.sha256_file(HERE / p) for p in
                        ("deposit_order.py", "followup_checks.py", "reference_checks.py",
                         "self_authorization.py")},
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    result["seconds"] = round(time.time() - t0, 1)
    w = meta["window"]
    out = Path(a.out_dir or results_dir) / f"deposit_order_{a.chain}_w{w[0]}-{w[1]}.json"
    out.write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: readings that differ from the frame order: "
          f"{result['against_the_frame_order']['readings_that_differ'] or 'none'} -> {out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
