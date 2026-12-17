#!/usr/bin/env python3
"""Two checks made after E19 (`scripts/matched_controls.py`): subsets of forged pairs and token ties.

Purpose
-------
Both describe E19 and were added after its results were known. They have no design of their own.

1. ``subsets`` (Optimism). Variants M2 and Z of E19 leave out cells that are too small, so they
   remove fewer forged pairs than M0. This part draws controls by degree stratum alone for exactly
   the forged pairs that M2 and Z cover. It separates the effect of the pairs removed from the
   effect of the further attribute. The controls are all other pairs of the stratum.
2. ``ties`` (every chain). The token of a pair is the one with the most records, and a tie goes to
   the lowest token pseudonym. This part repeats the variants that match the token (M1, M3, ZM1,
   ZM3) with a tie going to the highest pseudonym, and gives the number of tied pairs.

Draws, seed, order of the pairs, shares and p are those of E19; its functions are used unchanged.

Inputs: the pair lists and the record lists of the data record; `results/matched_controls_<chain>_*`.
Output: `results/control_checks_<chain>_w<from>-<to>.json`. Network: none.
Failure modes: ControlsError if a covered set has another size than in the E19 artefact.
Complexity: as one variant of E19 per subset and per tied variant.
Dependencies: numpy; matched_controls.py and the scripts it uses.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import matched_controls as mc  # noqa: E402

SUBSETS = {"optimism": ("M2", "Z")}
TIED = ("M1", "M3", "ZM1", "ZM3")
NAMES = mc.rc.SHARE_NAMES


def covered_pairs(code: str, a: dict, forged: np.ndarray) -> np.ndarray:
    """Forged pairs whose cell under `code` holds at least as many controls as forged pairs."""
    cell, allowed = mc.cells_of(a, code)
    size = int(cell.max()) + 1
    need = np.bincount(cell[forged], minlength=size)
    have = np.bincount(cell[~forged & allowed], minlength=size)
    return forged & (have >= need)[cell]


def degree_draws(target: np.ndarray, forged: np.ndarray, stratum: np.ndarray, o, s, n, raw_h,
                 draws: int = mc.DRAWS, seed: int = mc.SEED) -> dict:
    """The removal of `target` against `draws` removals of as many pairs that are not forged from
    each degree stratum. Raises ControlsError if a stratum holds too few."""
    observed = mc.rc.shares_of(mc.sa.compare(raw_h, mc.sa.heuristic(o[~target], s[~target], n), n))
    pools = []
    for h in np.unique(stratum[target]):
        pool, c = np.flatnonzero(~forged & (stratum == h)), int((target & (stratum == h)).sum())
        if len(pool) < c:
            raise mc.ControlsError(f"stratum {h}: {len(pool)} controls for {c} pairs")
        pools.append((pool, c))
    rng = np.random.default_rng(seed)
    vals, back = [], []
    for _ in range(draws):
        keep = np.ones(len(o), bool)
        keep[np.concatenate([rng.choice(p, size=c, replace=False) for p, c in pools])] = False
        c = mc.sa.compare(raw_h, mc.sa.heuristic(o[keep], s[keep], n), n)
        vals.append(mc.rc.shares_of(c))
        back.append(int(c["pairs_only_in_second"]))
    v, per = np.asarray(vals, float), {}
    for i, name in enumerate(NAMES):
        lo, hi = np.quantile(v[:, i], mc.QUANTILES)
        p = (1 + int((v[:, i] >= observed[i]).sum())) / (draws + 1)
        per[name] = {"observed": observed[i], "null_median": float(np.median(v[:, i])),
                     "null_q025": float(lo), "null_q975": float(hi), "p": p,
                     "reading": mc.EXCEEDS if p <= mc.P_LEVEL else mc.NOT_EXCEEDS}
    return {"forged_pairs": int(target.sum()), "draws": draws, "seed": seed, "by_share": per,
            "brought_back_max": max(back)}


def tied(pair: np.ndarray, token: np.ndarray, count: np.ndarray, m: int) -> np.ndarray:
    """Pairs whose token depends on the rule for ties."""
    low = mc.main_token(pair, token, count, m)
    return low != highest_token(pair, token, count, m)


def highest_token(pair: np.ndarray, token: np.ndarray, count: np.ndarray, m: int) -> np.ndarray:
    """As `mc.main_token`, with a tie going to the highest code."""
    top = int(token.max()) if len(token) else 0
    t = mc.main_token(pair, top - token, count, m)
    return np.where(t < 0, -1, top - t)


def run(d: dict, e19: dict, subsets=(), draws: int = mc.DRAWS, log=print) -> dict:
    o, s, n, forged = d["o"], d["s"], d["n"], d["forged"]
    m = len(o)
    a = mc.attributes(d)
    raw_h = mc.sa.heuristic(o, s, n)
    kept = (np.bincount(o, minlength=n)[o] <= mc.sa.DEGREE_CAP) \
        & (np.bincount(s, minlength=n)[s] <= mc.sa.DEGREE_CAP)
    out = {"subsets": {}, "ties": {}}
    for name in subsets:
        target = covered_pairs(mc.VARIANTS[name], a, forged)
        if int(target.sum()) != e19["variants"][name]["forged_pairs_covered"]:
            raise mc.ControlsError(f"{name}: the covered pairs differ from E19")
        out["subsets"][name] = degree_draws(target, forged, a["stratum"], o, s, n, raw_h, draws)
        log(f"subset {name}")
    z = d["registry"] & d["zero"]
    t = {"token": (d["pair"], d["token"], d["count"]),
         "zero_token": (d["pair"][z], d["token"][z], d["count"][z])}
    other = dict(a)
    for k, x in t.items():
        other[k] = highest_token(*x, m)
        ties = tied(*x, m)
        out["ties"][f"pairs_tied_{k}"] = int(ties.sum())
        out["ties"][f"forged_pairs_tied_{k}"] = int((ties & forged).sum())
    out["ties"]["variants"] = {}
    for name in TIED:
        v = mc.variant(mc.VARIANTS[name], other, o, s, n, forged, kept, raw_h, draws,
                       log=lambda *_: None)
        v.pop("seconds", None)
        out["ties"]["variants"][name] = v
        log(f"ties {name}: {v['status']}")
    out["ties"]["readings_that_differ"] = [
        f"{name}.{x}" for name, v in out["ties"]["variants"].items()
        for x in (("status",) if (v["status"] == mc.INFEASIBLE)
                  != (e19["variants"][name]["status"] == mc.INFEASIBLE) else NAMES if "by_share" in v
                  else ())
        if x == "status"
        or v["by_share"][x]["reading"] != e19["variants"][name]["by_share"][x]["reading"]]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=mc.CHAINS)
    ap.add_argument("--pairs-dir", default=str(mc.rc.PAIRS_DIR))
    ap.add_argument("--results-dir", default=str(mc.ROOT / "results"))
    a = ap.parse_args(argv)
    results = Path(a.results_dir)
    path = mc.rc.find_artefact(results, "matched_controls", a.chain)
    if path is None:
        raise FileNotFoundError(f"no matched_controls artefact for {a.chain}")
    e19 = json.loads(path.read_text())
    d = mc.read_lists(Path(a.pairs_dir), a.chain)
    lists = {x["file"]: x["sha256"] for x in (d["meta"], d["side"])}
    if lists != e19["manifest"]["lists"]:
        raise mc.ControlsError("the lists are not those of E19")
    res = {"chain": a.chain, "what": __doc__.split("\n")[0], "status": "post hoc, after E19",
           "window": e19["window"], "run_status": "of record"}
    res.update(run(d, e19, SUBSETS.get(a.chain, ()), log=lambda x: print(x, flush=True)))
    res["manifest"] = {"lists": lists, "inputs": {path.name: mc.rc.pf.sha256_file(path)},
                       "code_sha256": {p: mc.rc.pf.sha256_file(HERE / p) for p in
                                       ("control_checks.py", "matched_controls.py",
                                        "reference_checks.py", "self_authorization.py")},
                       "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    w = e19["window"]
    out = results / f"control_checks_{a.chain}_w{w[0]}-{w[1]}.json"
    out.write_text(json.dumps(res, indent=1, default=int) + "\n")
    print(f"{a.chain}: readings that differ {res['ties']['readings_that_differ']} -> {out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
