#!/usr/bin/env python3
"""Independent recomputation of `scripts/control_checks.py` from the released lists alone.

Uses the loader, the comparison of outputs and the draws of `rederive_matched_controls.py` (the
recomputation of E19) and imports nothing from `scripts/`. For the subsets it finds the covered
forged pairs again from the cells and draws from the degree strata. For the ties it gives each pair
the highest token pseudonym among those with the most records and recomputes the four variants.
Output: `verification/rederive_control_checks_<chain>.json`; exit 1 on any difference.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rederive_matched_controls as rd  # noqa: E402

CODES = dict(rd.VARIANTS)


def highest_tokens(pairs_dir: Path, chain: str) -> tuple[list, list, list]:
    """Per pair the token with most records, the highest on a tie (all records; zero-value registry
    records), and whether the choice was tied (all records, zero-value registry records)."""
    row = {}
    with gzip.open(Path(pairs_dir) / f"pairs_{chain}.csv.gz", "rt", encoding="ascii") as f:
        for r in csv.DictReader(f):
            row[(r["owner"], r["spender"])] = len(row)
    every, zero = defaultdict(Counter), defaultdict(Counter)
    with gzip.open(Path(pairs_dir) / f"pairs_{chain}_records.csv.gz", "rt", encoding="ascii") as f:
        for r in csv.DictReader(f):
            i = row[(r["owner"], r["spender"])]
            every[i][r["token_id"]] += int(r["records"])
            if r["registry"] == "1" and r["zero"] == "1":
                zero[i][r["token_id"]] += int(r["records"])

    def pick(c):
        if not c:
            return None, False
        best = max(c.values())
        t = [k for k, v in c.items() if v == best]
        return max(t), len(t) > 1
    a = [pick(every.get(i)) for i in range(len(row))]
    b = [pick(zero.get(i)) for i in range(len(row))]
    return [x[0] for x in a], [x[0] for x in b], [(x[1], y[1]) for x, y in zip(a, b)]


def subset(d: dict, code: str) -> dict:
    o, s, n, forged = d["o"].astype(np.int64), d["s"].astype(np.int64), d["n"], d["forged"]
    cells = defaultdict(lambda: [[], 0])
    for i, f in enumerate(forged.tolist()):
        k = (d["stratum"][i], d["S"][i] if "S" in code else 0)
        if f:
            cells[k][0].append(i)
        elif "Z" not in code or d["ZT"][i] is not None:
            cells[k][1] += 1
    target = sorted(i for f, c in cells.values() if c >= len(f) for i in f)
    need = Counter(d["stratum"][i] for i in target)
    words = np.random.default_rng(7).integers(0, 2**64, size=(n, 2), dtype=np.uint64)
    raw = rd.output(o, s, n, words)
    keep = np.ones(len(o), bool)
    keep[target] = False
    obs = [rd.share(x, y) for x, y in zip(raw, rd.output(o[keep], s[keep], n, words))]
    st = np.array(d["stratum"])
    pools = [(np.flatnonzero((st == h) & ~forged), need[h]) for h in sorted(need)]
    rng, vals, back = np.random.default_rng(rd.SEED), [], 0
    for _ in range(rd.DRAWS):
        keep = np.ones(len(o), bool)
        for p, c in pools:
            keep[rng.choice(p, size=c, replace=False)] = False
        out = rd.output(o[keep], s[keep], n, words)
        vals.append([rd.share(x, y) for x, y in zip(raw, out)])
        back = max(back, len(np.setdiff1d(out[0], raw[0], assume_unique=True)))
    v, r = np.array(vals), {"forged_pairs": len(target), "brought_back_max": back}
    for i, x in enumerate(("pairs", "addresses", "entities")):
        r[x] = {"observed": obs[i], "null_median": float(np.median(v[:, i])),
                "null_q025": float(np.quantile(v[:, i], 0.025)),
                "null_q975": float(np.quantile(v[:, i], 0.975)),
                "p": (1 + int((v[:, i] >= obs[i]).sum())) / (rd.DRAWS + 1)}
    return r


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--pairs-dir", default=str(rd.PAIRS))
    ap.add_argument("--results-dir", default=str(HERE.parent / "results"))
    a = ap.parse_args(argv)
    (path,) = Path(a.results_dir).glob(f"control_checks_{a.chain}_w*.json")
    theirs = json.loads(path.read_text())
    d = rd.load(Path(a.pairs_dir), a.chain)
    rows = []
    for name, t in theirs["subsets"].items():
        mine = subset(d, CODES[name])
        rows += [(f"{name}.{k}", mine[k], t[k]) for k in ("forged_pairs", "brought_back_max")]
        rows += [(f"{name}.{x}.{k}", mine[x][k], t["by_share"][x][k])
                 for x in ("pairs", "addresses", "entities") for k in mine[x]]
    tok, ztok, tied = highest_tokens(Path(a.pairs_dir), a.chain)
    ties = theirs["ties"]
    for j, k in enumerate(("token", "zero_token")):
        rows.append((f"tied {k}", sum(x[j] for x in tied), ties[f"pairs_tied_{k}"]))
        rows.append((f"forged tied {k}", sum(x[j] for x, f in zip(tied, d["forged"]) if f),
                     ties[f"forged_pairs_tied_{k}"]))
    d["T"], d["ZT"] = tok, ztok
    rd.VARIANTS = tuple((k, CODES[k]) for k in ties["variants"])
    cmp = rd.against(rd.recompute(d, log=lambda m: print(m, flush=True)), ties["variants"])
    diff = [f"{k}: {x} against {y}" for k, x, y in rows
            if x != y and not (isinstance(x, float) and abs(x - y) < 1e-12)] + cmp["differences"]
    n = len(rows) + cmp["compared"]
    res = {"chain": a.chain, "against": path.name, "compared": n, "equal": n - len(diff),
           "differences": diff}
    (HERE / f"rederive_control_checks_{a.chain}.json").write_text(json.dumps(res, indent=1) + "\n")
    print(f"{a.chain}: {res['equal']} of {n} equal {diff[:5]}")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
