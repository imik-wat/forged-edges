#!/usr/bin/env python3
"""Independent recomputation of E19 (`scripts/matched_controls.py`) from the released lists alone.

Written from the rule text of `docs/EXPERIMENT_CONTROLS.md`; imports nothing from `scripts/`. Reads
`pairs_<chain>.csv.gz` and `pairs_<chain>_records.csv.gz`, recomputes the attributes, the cells, the
draws and every share, and compares them with `results/matched_controls_<chain>_w*.json`.

How it differs from the script: attributes are built with dictionaries row by row; entities are
compared by a 128-bit signature of their members (two sums of random 64-bit words and the size),
not by labels; shares are symmetric difference over union of pair codes, address sets and
signatures. Shared with the script: numpy's generator and its `choice` (the draws must be the same
draws) and scipy's connected components.

Compared per variant: status, cells, small cells, covered pairs, and per share the observed value,
median, quantiles, maximum and p (floats to twelve decimals), and the median of the pairs brought
back. Output: `verification/rederive_matched_controls_<chain>.json`; exit 1 on any difference.
Failure modes: a missing list or result raises. Complexity: as the script.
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
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import connected_components

HERE = Path(__file__).resolve().parent
PAIRS = Path("/Volumes/Crucial X9/forged_edges_runs/release/pairs")
LIMIT, DRAWS, SEED, LEVEL, COVER = 10, 1000, 20261204, 0.05, 0.90
VARIANTS = (("M0", ""), ("M1", "T"), ("M2", "S"), ("M3", "TS"),
            ("Z", "Z"), ("ZM1", "ZT"), ("ZM2", "ZS"), ("ZM3", "ZTS"))


def klass(x: int) -> int:
    return 0 if x <= 1 else 1 if x <= LIMIT else 2


def load(pairs_dir: Path, chain: str) -> dict:
    pairs, forged = [], []
    with gzip.open(Path(pairs_dir) / f"pairs_{chain}.csv.gz", "rt", encoding="ascii") as f:
        for r in csv.DictReader(f):
            pairs.append((r["owner"], r["spender"]))
            forged.append(r["class"] == "forged")
    out_deg, in_deg = Counter(p[0] for p in pairs), Counter(p[1] for p in pairs)
    row = {p: i for i, p in enumerate(pairs)}
    by_token = [None] * len(pairs)
    by_zero = [None] * len(pairs)
    senders = [None] * len(pairs)
    names_owner = defaultdict(set)
    with gzip.open(Path(pairs_dir) / f"pairs_{chain}_records.csv.gz", "rt", encoding="ascii") as f:
        for r in csv.DictReader(f):
            i, c = row[(r["owner"], r["spender"])], int(r["records"])
            by_token[i] = by_token[i] or Counter()
            by_token[i][r["token_id"]] += c
            if r["registry"] == "1" and r["zero"] == "1":
                by_zero[i] = by_zero[i] or Counter()
                by_zero[i][r["token_id"]] += c
            senders[i] = senders[i] or set()
            senders[i].add(r["tx_sender_id"])
            names_owner[r["tx_sender_id"]].add(r["owner"])

    def top(c):
        return min(c, key=lambda t: (-c[t], t)) if c else None
    size = {a: len(v) for a, v in names_owner.items()}
    ids = {a: i for i, a in enumerate(sorted(set(out_deg) | set(in_deg)))}
    return {"o": np.array([ids[p[0]] for p in pairs]), "s": np.array([ids[p[1]] for p in pairs]),
            "n": len(ids), "forged": np.array(forged),
            "stratum": [klass(out_deg[a]) * 3 + klass(in_deg[b]) for a, b in pairs],
            "T": [top(c) for c in by_token], "ZT": [top(c) for c in by_zero],
            "S": [klass(max(size[a] for a in x)) for x in senders]}


def output(o, s, n, words) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """(codes of the kept pairs, clustered addresses, signatures of the entities), each sorted."""
    k = (np.bincount(o, minlength=n)[o] <= LIMIT) & (np.bincount(s, minlength=n)[s] <= LIMIT)
    a, b = o[k], s[k]
    nodes = np.unique(np.concatenate([a, b]))
    _, lab = connected_components(csr_matrix((np.ones(len(a), np.int8), (a, b)), shape=(n, n)),
                                  directed=False)
    _, e = np.unique(lab[nodes], return_inverse=True)
    sig = np.zeros((int(e.max()) + 1, 3), np.uint64)
    for j in (0, 1):
        np.add.at(sig[:, j], e, words[nodes, j])
    sig[:, 2] = np.bincount(e).astype(np.uint64)
    sig = np.unique(np.ascontiguousarray(sig).view("V24").ravel())
    return np.sort(a * np.int64(n) + b), nodes, sig


def share(x: np.ndarray, y: np.ndarray) -> float:
    both = len(np.intersect1d(x, y, assume_unique=True))
    return (len(x) + len(y) - 2 * both) / (len(x) + len(y) - both)


def recompute(d: dict, draws: int = DRAWS, log=print) -> dict:
    o, s, n, forged = d["o"].astype(np.int64), d["s"].astype(np.int64), d["n"], d["forged"]
    words = np.random.default_rng(99).integers(0, 2**64, size=(n, 2), dtype=np.uint64)
    raw = output(o, s, n, words)
    in_raw = np.isin(o * np.int64(n) + s, raw[0])
    res = {}
    for name, code in VARIANTS:
        tok = d["ZT" if "Z" in code else "T"] if "T" in code else [""] * len(o)
        con = d["S"] if "S" in code else [0] * len(o)
        cells = defaultdict(lambda: ([], []))
        for i, (st, t, c, f) in enumerate(zip(d["stratum"], tok, con, forged.tolist())):
            if f:
                cells[(st, t, c)][0].append(i)
            elif "Z" not in code or d["ZT"][i] is not None:
                cells[(st, t, c)][1].append(i)
        used = {k: v for k, v in cells.items() if v[0]}
        good = sorted(k for k, v in used.items() if len(v[1]) >= len(v[0]))
        target = np.array(sorted(i for k in good for i in used[k][0]), np.int64)
        total = int((forged & in_raw).sum())
        kept = int(in_raw[target].sum()) if len(target) else 0
        status = ("full" if len(good) == len(used) else
                  "partial" if kept / total >= COVER else "not feasible")
        r = res[name] = {"status": status, "cells": len(used), "small": len(used) - len(good),
                         "covered": len(target), "covered_kept": kept}
        if status == "not feasible":
            continue
        keep = np.ones(len(o), bool)
        keep[target] = False
        obs = [share(x, y) for x, y in zip(raw, output(o[keep], s[keep], n, words))]
        rng = np.random.default_rng(SEED)
        pools = [(np.array(used[k][1]), len(used[k][0])) for k in good]
        vals, back = [], []
        for j in range(draws):
            keep = np.ones(len(o), bool)
            for p, c in pools:
                keep[rng.choice(p, size=c, replace=False)] = False
            out = output(o[keep], s[keep], n, words)
            vals.append([share(x, y) for x, y in zip(raw, out)])
            back.append(len(np.setdiff1d(out[0], raw[0], assume_unique=True)))
        v = np.array(vals)
        for i, x in enumerate(("pairs", "addresses", "entities")):
            r[x] = {"observed": obs[i], "p": (1 + int((v[:, i] >= obs[i]).sum())) / (draws + 1),
                    "null_median": float(np.median(v[:, i])), "null_max": float(v[:, i].max()),
                    "null_q025": float(np.quantile(v[:, i], 0.025)),
                    "null_q975": float(np.quantile(v[:, i], 0.975))}
        r["back"] = float(np.median(back))
        log(f"{name}: {status}")
    return res


def against(mine: dict, theirs: dict) -> dict:
    """{"compared", "equal", "differences"} over every quantity named in the header."""
    n, diff = 0, []
    if list(mine) != list(theirs):
        diff.append("the variants")
    for name, m in mine.items():
        t = theirs[name]
        rows = [(k, m[k], t[j]) for k, j in (
            ("status", "status"), ("cells", "cells"), ("small", "cells_too_small"),
            ("covered", "forged_pairs_covered"),
            ("covered_kept", "forged_pairs_in_the_raw_output_covered"))]
        if m["status"] != "not feasible":
            rows.append(("back", m["back"], t["brought_back_median"]))
            rows += [(f"{x}.{k}", m[x][k], t["by_share"][x][k])
                     for x in ("pairs", "addresses", "entities") for k in m[x]]
        for k, a, b in rows:
            n += 1
            if a != b and not (isinstance(a, float) and abs(a - b) < 1e-12):
                diff.append(f"{name}.{k}: {a} against {b}")
    return {"compared": n, "equal": n - len(diff), "differences": diff}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--pairs-dir", default=str(PAIRS))
    ap.add_argument("--results-dir", default=str(HERE.parent / "results"))
    a = ap.parse_args(argv)
    (path,) = [p for p in Path(a.results_dir).glob(f"matched_controls_{a.chain}_w*.json")]
    mine = recompute(load(Path(a.pairs_dir), a.chain), log=lambda m: print(m, flush=True))
    res = {"chain": a.chain, "against": path.name} | against(mine, json.loads(path.read_text())["variants"])
    (HERE / f"rederive_matched_controls_{a.chain}.json").write_text(json.dumps(res, indent=1) + "\n")
    print(f"{a.chain}: {res['equal']} of {res['compared']} equal {res['differences'][:5]}")
    return 1 if res["differences"] else 0


if __name__ == "__main__":
    sys.exit(main())
