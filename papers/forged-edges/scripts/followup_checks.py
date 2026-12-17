#!/usr/bin/env python3
"""E17: post hoc checks of the matched removal, the related pairs and the system addresses on Base.

Design: `docs/EXPERIMENT_FOLLOWUP.md`, written and committed before this script's run of record.
Every part is a description; the paper reports each one as post hoc.

Parts (design sections)
-----------------------
1 strata     the draws of E13 under six schemes of degree classes; per draw the pairs brought back
             under the limit, the three shares, the reading and the raw entities touched. The
             design scheme must reproduce the E13 artefact exactly.
2 related    the no-forged comparison with the related forged pairs counted as not forged, and with
             only the poisoning ones counted as forged. Classes from the released pair lists
             (Arbitrum One, Optimism) or from `export_pairs.fs_columns` (Base, needs the Transfer
             corpus).
3 special    candidate pairs with an end below 0x10000 (Base; the other two chains are covered by
             `special_accounts.py`): counts, and the comparisons with and without them at four limits.
4 tokens     forged records and pairs by registry token, and the forged pairs of each in the raw output.
5 listed     the E8 listed variant against its own no-forged arm (must reproduce E8) and against the
             two main no-forged arms.
6 pilots     the three pilot artefacts of Arbitrum One, described.

Inputs: the frame of `pair_frame.py`; the artefacts of record of the attribution, E8, E13 and
`forged_senders.py`; the released pair lists and the release key (part 2, Arbitrum One and
Optimism); the Transfer corpus (part 2, Base); `analysis/config/tokens.json`.
Output: `results/followup_<chain>_w<from>-<to>.json` (`_DEV` unless `--of-record`).
Failure modes (loud): FollowupError when a reproduction fails or an input differs from its record;
everything `pair_frame.load` and `export_pairs.fs_columns` raise.
Complexity: R heuristic runs per scheme and chain (about a minute on Base for R = 1,000), plus one
scan of the Transfer corpus for Base part 2.
Dependencies: numpy, scipy; the scripts named above.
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
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import pair_frame as pf  # noqa: E402
import reference_checks as rc  # noqa: E402

sa, xp, aa = rc.sa, rc.xp, rc.aa
DESIGN = HERE.parent / "docs" / "EXPERIMENT_FOLLOWUP.md"
CHAINS = rc.CHAINS
SEED, DRAWS, P_LEVEL = rc.SEED, rc.DRAWS, rc.P_LEVEL
SHARES, SHARE_NAMES = rc.SHARES, rc.SHARE_NAMES
FORGED, OC = aa.FORGED, aa.OWNER_CAUSED
# Upper ends of the classes of each scheme; the last class is open (design section 1).
SCHEMES = {
    "design": (1, 10),
    "exact": (1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
    "A": (1, 2, 3, 5, 10, 20, 50, 100),
    "B": (1, 2, 4, 8, 10, 16, 32, 64),
    "C": (1, 2, 3, 4, 10, 30, 100, 1000),
    "above": (1, 10, 20, 50, 100, 1000),
}
LIMITS = (5, 10, 20, 50)
SPECIAL_COLUMNS = ("owner_below_0x10000", "spender_below_0x10000")
FS_RELATED, FS_POISONING = "related", "poisoning"
PILOTS = (("self_authorization", "self_authorization_arbitrum-one_w443000000-491701806_PILOT.json"),
          ("self_authorization", "self_authorization_arbitrum-one_w472000000-491701806_PILOT.json"),
          ("approval_attribution", "approval_attribution_arbitrum-one_w443000000-491701806_PILOT.json"))
SHARE_DECIMALS = 8


class FollowupError(RuntimeError):
    """A reproduction failed or an input differs from its record."""


# ================================================================================================
# 1. Classes of the matched removal
# ================================================================================================
def classes(degrees: np.ndarray, edges: tuple[int, ...]) -> np.ndarray:
    """Class index of each degree: 0 for degrees up to edges[0], ..., len(edges) above the last.
    With edges (1, 10) this equals `reference_checks.bucket_fine`."""
    if list(edges) != sorted(set(edges)) or edges[0] < 1:
        raise ValueError(f"edges must be increasing positive integers: {edges}")
    return np.searchsorted(np.asarray(edges, np.int64), np.asarray(degrees, np.int64), side="left")


def strata(o: np.ndarray, s: np.ndarray, n: int, edges: tuple[int, ...]) -> np.ndarray:
    """Stratum of every candidate pair: class of the owner's out-degree times the number of
    classes plus class of the spender's in-degree (both among the candidate pairs)."""
    k = len(edges) + 1
    outd, ind = np.bincount(o, minlength=n), np.bincount(s, minlength=n)
    return classes(outd[o], edges) * k + classes(ind[s], edges)


def kept_in_raw(o: np.ndarray, s: np.ndarray, n: int, cap: int = sa.DEGREE_CAP) -> np.ndarray:
    """The keep rule of `self_authorization.heuristic` on the candidate pairs."""
    outd, ind = np.bincount(o, minlength=n), np.bincount(s, minlength=n)
    return (outd[o] <= cap) & (ind[s] <= cap)


def touched(raw_h: dict, o: np.ndarray, idx: np.ndarray, kept: np.ndarray) -> int:
    """Entities of the raw output that hold a kept pair among the pairs `idx`."""
    sel = idx[kept[idx]]
    if not len(sel):
        return 0
    lab = raw_h["labels"][o[sel]]
    if (lab < 0).any():
        raise FollowupError("a kept pair has an owner outside every entity")
    return int(len(np.unique(lab)))


def scheme_draws(o, s, n, forged, raw_h, observed: dict, edges, kept, draws: int = DRAWS,
                 seed: int = SEED, log=print) -> dict:
    """The draws of E13 under one scheme of classes (design section 1)."""
    t0 = time.time()
    st = strata(o, s, n, edges)
    need = dict(sorted(Counter(st[forged].tolist()).items()))
    short = {str(k): {"forged": c, "other": int((~forged & (st == k)).sum())}
             for k, c in need.items() if int((~forged & (st == k)).sum()) < c}
    base = {"edges": list(edges), "classes": len(edges) + 1,
            "forged_pairs_by_stratum": {str(k): c for k, c in need.items()}}
    if short:
        return base | {"feasible": False, "strata_too_small": short}
    pools = {k: np.flatnonzero(~forged & (st == k)) for k in need}
    rng = np.random.default_rng(seed)
    obs = rc.shares_of(observed)
    vals, back, tch, readings = [], [], [], Counter()
    for r in range(draws):
        drop = np.concatenate([rng.choice(pools[k], size=c, replace=False) for k, c in need.items()])
        keep = np.ones(len(o), bool)
        keep[drop] = False
        c = sa.compare(raw_h, sa.heuristic(o[keep], s[keep], n), n)
        vals.append(rc.shares_of(c))
        back.append(int(c["pairs_only_in_second"]))
        tch.append(touched(raw_h, o, drop, kept))
        readings[c["reading"]] += 1
        if r % 250 == 0:
            log(f"  scheme {edges}: draw {r:,} of {draws:,}, {time.time() - t0:.0f}s")
    v = np.asarray(vals, float)
    per = {}
    for i, name in enumerate(SHARE_NAMES):
        p = (1 + int((v[:, i] >= obs[i]).sum())) / (draws + 1)
        per[name] = {"observed": obs[i], "p": p,
                     "null_median": float(np.median(v[:, i])),
                     "null_q95": float(np.quantile(v[:, i], 0.95)),
                     "null_max": float(v[:, i].max()),
                     "reading": "exceeds matched removal" if p <= P_LEVEL else "does not exceed"}
    b = np.asarray(back)
    return base | {
        "feasible": True, "draws": draws, "seed": seed,
        "null_readings": dict(readings), "by_share": per,
        "brought_back": {"median": float(np.median(b)), "min": int(b.min()), "max": int(b.max()),
                         "draws_at_least_the_forged_removal":
                             int((b >= int(observed["pairs_only_in_second"])).sum())},
        "entities_touched": {"median": float(np.median(tch)), "min": int(min(tch)),
                             "max": int(max(tch))},
        "per_draw": {"brought_back": back, "entities_touched": tch,
                     "shares": {name: [round(float(x), SHARE_DECIMALS) for x in v[:, i]]
                                for i, name in enumerate(SHARE_NAMES)}},
        "seconds": round(time.time() - t0, 1)}


def check_design(result: dict, reference: dict) -> None:
    """The design scheme must reproduce the E13 artefact exactly."""
    ref = reference["null"]
    if ref["stratification"] != "fine":
        raise FollowupError("the E13 artefact did not use the fine strata")
    if result["forged_pairs_by_stratum"] != ref["forged_pairs_by_stratum"]:
        raise FollowupError("the forged pairs by stratum differ from E13")
    if result["null_readings"] != ref["null_readings"]:
        raise FollowupError("the readings of the draws differ from E13")
    for name in SHARE_NAMES:
        for k in ("observed", "p", "null_median", "null_q95", "null_max"):
            if result["by_share"][name][k] != ref["by_share"][name][k]:
                raise FollowupError(f"design scheme: {name}.{k} differs from E13 "
                                    f"({result['by_share'][name][k]} != {ref['by_share'][name][k]})")


def part_strata(o, s, n, forged, raw_h, observed, reference: dict, draws: int = DRAWS,
                seed: int = SEED, schemes: dict = SCHEMES, log=print) -> dict:
    kept = kept_in_raw(o, s, n)
    if int(kept.sum()) != raw_h["summary"]["pairs_kept"]:
        raise FollowupError("the keep rule differs from the raw output")
    fidx = np.flatnonzero(forged)
    out = {"forged_removal": {"brought_back": int(observed["pairs_only_in_second"]),
                              "output_pairs_removed": int(kept[fidx].sum()),
                              "entities_touched": touched(raw_h, o, fidx, kept)},
           "schemes": {}}
    for name, edges in schemes.items():
        log(f"scheme {name}")
        res = scheme_draws(o, s, n, forged, raw_h, observed, edges, kept, draws, seed, log)
        if name == "design":
            if (reference["null"]["draws"], reference["null"]["seed"]) == (draws, seed):
                check_design(res, reference)
                res["reproduces_e13"] = True
            else:
                res["reproduces_e13"] = "not checked (draws or seed differ from E13)"
        out["schemes"][name] = res
    return out


# ================================================================================================
# 2. Related forged pairs
# ================================================================================================
def released_fs_classes(frame: dict, key: bytes, pairs_dir: Path) -> tuple[np.ndarray, dict]:
    """`fs_class` of every candidate pair from the released list (empty for pairs not forged),
    with the checks of `reference_checks.released_poisoning`."""
    chain = frame["chain"]
    meta = json.loads((Path(pairs_dir) / f"pairs_{chain}.json").read_text())
    data = (Path(pairs_dir) / meta["file"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise FollowupError("the released pair list differs from its record")
    pseudo = xp.pseudonymise(key, chain, frame["nodes"])
    index = {(pseudo[a], pseudo[b]): i for i, (a, b) in
             enumerate(zip(frame["o_ids"].tolist(), frame["s_ids"].tolist()))}
    cls = pf.column(frame, "class")
    out = np.full(len(frame["o_ids"]), "", dtype=object)
    rows = 0
    for row in csv.DictReader(io.StringIO(gzip.decompress(data).decode("ascii"))):
        rows += 1
        i = index.get((row["owner"], row["spender"]))
        if i is None:
            raise FollowupError("a released pair is not in the frame")
        if row["class"] != cls[i]:
            raise FollowupError("a released class differs from the frame's")
        out[i] = row.get("fs_class", "")
    if rows != len(frame["o_ids"]):
        raise FollowupError("the released list and the frame differ in size")
    want = meta["counts"]["by_column"].get("fs_class")
    got = {k: v for k, v in Counter(out.tolist()).items() if k}
    if want is None or {k: v for k, v in want.items() if k} != got:
        raise FollowupError("the released fs_class counts differ from the list's record")
    return out, {"file": meta["file"], "sha256": meta["sha256"]}


def computed_fs_classes(frame: dict, transfers_dir: Path, token_results_dir: Path,
                        senders_artefact: dict, workers: int) -> np.ndarray:
    """`fs_class` of every candidate pair computed from the Transfer corpus (Base)."""
    codes = np.asarray([aa.PAIR_CODE[c] for c in pf.column(frame, "class")], np.int64)
    checks = xp.Checks()
    cls, _ = xp.fs_columns(frame["chain"], frame["o_ids"], frame["s_ids"], frame["n_nodes"], codes,
                           frame["rows"], frame["need_idx"], Path(token_results_dir),
                           Path(transfers_dir), workers, senders_artefact, checks)
    checks.raise_if_failed(frame["chain"])
    return np.asarray(cls, dtype=object)


def part_related(frame: dict, fs: np.ndarray, raw_h: dict, source: dict) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    forged = pf.column(frame, "class") == FORGED
    if set(np.flatnonzero(forged).tolist()) != set(np.flatnonzero(fs != "").tolist()):
        raise FollowupError("the pairs with an fs_class are not the forged pairs")
    kept = kept_in_raw(o, s, n)
    out = {"source": source,
           "forged_pairs_by_class": dict(sorted(Counter(fs[forged].tolist()).items())),
           "in_the_raw_output_by_class": dict(sorted(Counter(fs[forged & kept].tolist()).items())),
           "comparisons": {}}
    for name, removed in (("related_not_forged", forged & (fs != FS_RELATED)),
                          ("poisoning_only_forged", forged & (fs == FS_POISONING))):
        c = sa.compare(raw_h, sa.heuristic(o[~removed], s[~removed], n), n)
        out["comparisons"][name] = c
    out["readings"] = {k: v["reading"] for k, v in out["comparisons"].items()}
    return out


# ================================================================================================
# 3. System addresses (Base)
# ================================================================================================
def part_special(frame: dict) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    low_o = pf.column(frame, SPECIAL_COLUMNS[0]) == "1"
    low_s = pf.column(frame, SPECIAL_COLUMNS[1]) == "1"
    special = low_o | low_s
    cls = pf.column(frame, "class")
    arms = {"raw": np.ones(len(o), bool), "no_forged": cls != FORGED, "owner_caused": cls == OC}
    out = {"pairs": {"owner_only": int((low_o & ~low_s).sum()),
                     "spender_only": int((low_s & ~low_o).sum()),
                     "both": int((low_o & low_s).sum()), "any": int(special.sum())},
           "by_class": dict(sorted(Counter(cls[special].tolist()).items())),
           "limits": {}}
    changed = []
    for cap in LIMITS:
        h = {k: sa.heuristic(o[m], s[m], n, cap) for k, m in arms.items()}
        hw = {k: sa.heuristic(o[m & ~special], s[m & ~special], n, cap) for k, m in arms.items()}
        raw_kept = kept_in_raw(o, s, n, cap)
        per = {"special_pairs_kept_in_raw": int((special & raw_kept).sum())}
        for name, (a, b) in (("raw_vs_no_forged", ("raw", "no_forged")),
                             ("raw_vs_owner_caused", ("raw", "owner_caused"))):
            with_ = sa.compare(h[a], h[b], n)
            without = sa.compare(hw[a], hw[b], n)
            per[name] = {"with": with_, "without": without}
            if with_["reading"] != without["reading"]:
                changed.append(f"{name} at {cap}")
        out["limits"][str(cap)] = per
    out["labels_that_change_without_them"] = changed
    return out


# ================================================================================================
# 4. Forged records by token
# ================================================================================================
def part_tokens(frame: dict, symbols: dict) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    cls = pf.column(frame, "class")
    kept = kept_in_raw(o, s, n)
    need = frame["need_idx"]
    records, pairs = Counter(), {}
    for r in frame["rows"]:
        i = int(need[r["pair"]])
        if cls[i] != FORGED:
            continue
        t = str(r["token"]).lower()
        records[t] += 1
        pairs.setdefault(t, set()).add(i)
    rows = [{"token": t, "symbol": symbols.get(t), "in_the_registry": t in symbols,
             "records": records[t], "pairs": len(pairs[t]),
             "pairs_in_the_raw_output": int(sum(1 for i in pairs[t] if kept[i]))}
            for t in sorted(records, key=lambda x: (-records[x], x))]
    forged_idx = set(np.flatnonzero(cls == FORGED).tolist())
    with_records = set().union(*pairs.values()) if pairs else set()
    if with_records != forged_idx:
        raise FollowupError("the forged pairs and the pairs of the forged records differ")
    return {"tokens": rows, "records": int(sum(records.values())),
            "records_outside_the_registry": int(sum(records[t] for t in records
                                                    if t not in symbols)),
            "forged_pairs": len(forged_idx)}


# ================================================================================================
# 5. The listed variant of E8
# ================================================================================================
def part_listed(frame: dict, e8: dict, h_nf: dict) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    listed, primary = pf.column(frame, "e8_listed"), pf.column(frame, "e8_primary")
    h_e = sa.heuristic(o[listed == OC], s[listed == OC], n)
    h_own = sa.heuristic(o[listed != FORGED], s[listed != FORGED], n)
    h_primary = sa.heuristic(o[primary != FORGED], s[primary != FORGED], n)
    own = sa.compare(h_own, h_e, n)
    if own != e8["loss_at_the_limit_of_ten"]["listed"]["comparison"]:
        raise FollowupError("the listed comparison does not reproduce E8")
    return {"own_no_forged_arm": own,
            "no_forged_arm_of_the_attribution": sa.compare(h_nf, h_e, n),
            "primary_no_forged_arm_of_e8": sa.compare(h_primary, h_e, n),
            "arm_pairs": {"E_listed": int((listed == OC).sum()),
                          "no_forged_listed": int((listed != FORGED).sum()),
                          "no_forged_attribution": int((pf.column(frame, "class") != FORGED).sum()),
                          "no_forged_primary": int((primary != FORGED).sum())},
            "reproduces_e8": True}


# ================================================================================================
# 6. Pilots
# ================================================================================================
def _get(d: dict, path: str):
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d:
            raise FollowupError(f"pilot artefact lacks {path}")
        d = d[k]
    return d


def part_pilots(results_dir: Path, pilots=PILOTS) -> list[dict]:
    out = []
    for kind, name in pilots:
        d = json.loads((Path(results_dir) / name).read_text())
        if d.get("run_status") != "pilot":
            raise FollowupError(f"{name} is not a pilot artefact")
        cand = "funnel.candidate_pairs" if kind == "self_authorization" else "candidates.pairs"
        out.append({"file": name, "script": kind, "blocks": _get(d, "window.blocks"),
                    "chunks_used": _get(d, "window.chunks_used"),
                    "candidate_pairs": _get(d, cand),
                    "raw_pairs_kept": _get(d, "arms.raw.pairs_kept"),
                    "reading_upper_bound": _get(d, "reading_upper_bound"),
                    "reading_lower_bound": _get(d, "reading_lower_bound"),
                    "verdict": _get(d, "verdict"),
                    "sha256": pf.sha256_file(Path(results_dir) / name)})
    return out


# ================================================================================================
# Run
# ================================================================================================
def run(frame: dict, attribution: dict, reference: dict, e8: dict | None, fs: np.ndarray | None,
        fs_source: dict | None, symbols: dict, results_dir: Path, draws: int = DRAWS,
        seed: int = SEED, log=print) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    cls = pf.column(frame, "class")
    forged = cls == FORGED
    raw_h = sa.heuristic(o, s, n)
    h_nf = sa.heuristic(o[~forged], s[~forged], n)
    observed = sa.compare(raw_h, h_nf, n)
    if observed != attribution["comparisons"]["raw_vs_no_forged"]:
        raise FollowupError("the no-forged comparison does not reproduce the attribution")
    if raw_h["summary"]["pairs_kept"] != attribution["arms"]["raw"]["pairs_kept"]:
        raise FollowupError("the raw output differs from the attribution")
    out = {"design": "docs/EXPERIMENT_FOLLOWUP.md", "window": {"blocks": frame["window"]},
           "degree_limit": sa.DEGREE_CAP, "no_forged_comparison": observed}
    out["strata"] = part_strata(o, s, n, forged, raw_h, observed, reference, draws, seed, log=log)
    out["related"] = (part_related(frame, fs, raw_h, fs_source) if fs is not None
                      else {"run": False, "reason": "no sender classes given"})
    if all(c in frame["columns"] for c in SPECIAL_COLUMNS) and frame["chain"] == "base":
        out["special"] = part_special(frame)
    out["tokens"] = part_tokens(frame, symbols)
    if e8 is not None and "e8_listed" in frame["columns"]:
        out["listed"] = part_listed(frame, e8, h_nf)
    if frame["chain"] == "arbitrum-one":
        out["pilots"] = part_pilots(results_dir)
    out["readings"] = {
        "strata": {k: ({x: v["by_share"][x]["reading"] for x in SHARE_NAMES} if v["feasible"]
                       else "infeasible") for k, v in out["strata"]["schemes"].items()},
        "related": out["related"].get("readings", "not run")}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--draws", type=int, default=DRAWS)
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--results-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--frame-dir", default=str(pf.FRAME_DIR))
    ap.add_argument("--pairs-dir", default=str(rc.PAIRS_DIR))
    ap.add_argument("--key", default=str(xp.DEFAULT_KEY))
    ap.add_argument("--transfers-dir", default=None,
                    help="Transfer corpus root (data/raw/hypersync); needed for part 2 on Base")
    ap.add_argument("--token-results-dir", default=str(xp.REPO / "results"))
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--of-record", action="store_true")
    a = ap.parse_args(argv)
    if a.of_record and (a.draws != DRAWS or a.seed != SEED):
        ap.error("--of-record needs the default draws and seed")
    if a.of_record and a.chain == "base" and not a.transfers_dir:
        ap.error("--of-record on Base needs --transfers-dir (part 2)")
    results_dir = Path(a.results_dir)
    t0 = time.time()
    frame, frame_sha = pf.load(a.chain, with_e11=a.chain in rc.E11_CHAINS,
                               frame_dir=Path(a.frame_dir), artefacts_dir=results_dir)
    paths = {"attribution": rc.find_artefact(results_dir, "approval_attribution", a.chain),
             "reference": rc.find_artefact(results_dir, "reference", a.chain),
             "e8": rc.find_artefact(results_dir, "undecided_pairs", a.chain),
             "forged_senders": rc.find_artefact(results_dir, "forged_senders", a.chain)}
    for k in ("attribution", "reference", "forged_senders"):
        if paths[k] is None:
            raise FileNotFoundError(f"no {k} artefact of record for {a.chain}")
    attribution = json.loads(paths["attribution"].read_text())
    reference = json.loads(paths["reference"].read_text())
    e8 = json.loads(paths["e8"].read_text()) if paths["e8"] else None
    if a.chain in rc.E11_CHAINS:
        key = xp.load_or_create_key(Path(a.key), create=False)
        fs, fs_source = released_fs_classes(frame, key, Path(a.pairs_dir))
    elif a.transfers_dir:
        senders = json.loads(paths["forged_senders"].read_text())
        fs = computed_fs_classes(frame, Path(a.transfers_dir) / a.chain,
                                 Path(a.token_results_dir), senders, a.workers)
        fs_source = {"computed_by": "export_pairs.fs_columns",
                     "checked_against": paths["forged_senders"].name}
    else:
        fs, fs_source = None, None
    result = run(frame, attribution, reference, e8, fs, fs_source, rc.registry_symbols(a.chain),
                 results_dir, a.draws, a.seed)
    result["chain"] = a.chain
    result["run_status"] = "of record" if a.of_record else "development"
    result["validation"] = {"ok": True, "reproductions": "passed"}
    result["manifest"] = {
        "design_sha256": pf.sha256_file(DESIGN),
        "code_sha256": {p: pf.sha256_file(HERE / p) for p in
                        ("followup_checks.py", "reference_checks.py", "pair_frame.py",
                         "export_pairs.py", "self_authorization.py", "forged_senders.py")},
        "frame_sha256": frame_sha, "frame_artefacts": frame["artefacts"],
        "inputs": {p.name: pf.sha256_file(p) for p in paths.values() if p},
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    result["seconds"] = round(time.time() - t0, 1)
    w = frame["window"]
    name = f"followup_{a.chain}_w{w[0]}-{w[1]}" + ("" if a.of_record else "_DEV") + ".json"
    (results_dir / name).write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: {result['readings']} -> {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
