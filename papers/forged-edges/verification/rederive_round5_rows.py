#!/usr/bin/env python3
"""Independent recount of E16, part 2 (`docs/EXPERIMENT_ROUND5_CHECKS.md`, section 4).

Purpose
    Recount, from the frame of one chain and the design alone, the four counts of the filter table
    for the three restricted arms (E_minus, E, V_sent_registry) and the four filters of E11
    (no_zero_records, state_change, state_consistent, strict), so that the run script's numbers
    can be checked against a second count. Written from section 4 of the E16 design and the
    definitions given with the specification of this recount; the run script (`scripts/round5_checks.py`)
    and its tests were not read.

Definitions used
    Candidate pairs: the pairs (o_ids, s_ids) of the frame (pairs between active EOAs as the frame
    gives them). Class of a pair: frame column `class` (owner_caused, incomplete, forged,
    unresolved).
    Arms (masks over the candidate pairs):
      raw              every candidate pair;
      E                `e8_primary` == "owner_caused";
      E_minus          E and `w1_allowance_spent_only` != "1";
      V_sent_registry  `registry_positive` == "1", or some record of the pair with record class
                       "owner_sent" and row field `registry` true, or some record with flag `r1`
                       (permit evidence) or `r3` (code evidence);
      no_zero_records  `e11_no_zero_records` == "1";
      state_change     `e11_state_change` == "1";
      state_consistent `e11_state_consistent` == "1";
      strict           `registry_positive` == "1".
    Records: the frame's `rows`; a row belongs to the candidate pair need_idx[row["pair"]], and its
    owner and spender must be those of that pair.
    Heuristic output of an arm: a pair of the arm is kept if its owner has at most 10 spenders and
    its spender at most 10 owners among the arm's pairs.
    Counts per arm (section 4):
      forged_pairs_kept: pairs of the arm whose class is forged;
      forged_pairs_in_its_output: forged pairs kept in the arm's output;
      owner_caused_pairs_removed: owner-caused candidate pairs not in the arm;
      owner_caused_pairs_of_the_raw_output_missing_from_its_output: owner-caused pairs kept in the
        output of the raw arm and not kept in the arm's output.
    Also reported (not asked for by the four counts, for the checks the design names): the raw
    arm's size, owner-caused and forged counts and output (the design checks these against the
    filter artefact before any count is formed); each arm's size and output summary; each arm's
    output compared with the output of the owner-caused arm (`class` == "owner_caused") under the
    comparison rule of E15 (three shares and the reading word); the number of V_sent_registry pairs
    outside E_minus (E14 describes V_sent_registry as a variant of E_minus, so 0 is expected; it is
    reported, not enforced); counts of the records by evidence.

What is shared with other code (exactly)
    Imported, by file path, from `verification/rederive_two_sided.py` (the independent recount of
    E15, which itself imports nothing from `scripts/`): `RecountError`, `sha256_file`,
    `build_frame` (validation of nodes, ids, duplicate pairs, column lengths, presence of `class`
    and of the two E8 columns on Arbitrum One and Optimism), `pair_codes`, `heuristic` (degree
    limit 10 over the arm's pairs, then undirected components), `compare` (the comparison rule),
    `_member` (sorted membership), `FRAME_FILES` and `DEFAULT_RUNS` (default frame location). The
    SHA-256 of that file is recorded in the report. Nothing is imported from `scripts/`. The parsing
    of the record rows, the arms and the four counts are written here. The names of the record
    fields (`pair`, `owner`, `spender`, `class`, `registry`, `r1`, `r3`) and the value sets of the
    pair classes and record classes were taken from the frame description of `scripts/pair_frame.py`
    and the class constants of `scripts/approval_attribution.py` (read, not imported), so that a
    misspelt label raises instead of giving a count of 0.

Inputs
    The frame pickle of the chain (default `<runs>/frames/<chain>_e11.pkl`), with its sidecar
    `<frame>.json` checked when present.

Outputs
    A JSON report: `chain`, `status` "ok", `arms` {name: the four counts}, and the further blocks
    named above, the frame's SHA-256 and the SHA-256 of this file and of the shared file.

Failure modes (all raise RecountError, nothing is skipped silently)
    Everything `build_frame` raises; a chain other than Arbitrum One or Optimism (part 2 needs the
    E8 columns); a column missing (`registry_positive`, the three `e11_` columns); a flag column
    with a value other than "0" or "1"; a pair class or E8 class outside the four classes; frame
    keys `rows` or `need_idx` missing; `need_idx` out of range or not unique; a row without a needed
    key, with a pair index outside need_idx, whose owner or spender differs from its pair, with a
    record class outside the known ones, or with a flag that is not a boolean; a frame whose
    SHA-256 differs from its sidecar.

Complexity
    O(P + R) time and memory for P candidate pairs and R record rows (one Python loop over the
    rows for their validation), plus one run of the heuristic per arm (eight arms).

Usage
    python -I verification/rederive_round5_rows.py <chain> --out <report.json>
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import pickle
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

_SHARED_PATH = Path(__file__).resolve().parent / "rederive_two_sided.py"
_SPEC = importlib.util.spec_from_file_location("rederive_two_sided", _SHARED_PATH)
rts = importlib.util.module_from_spec(_SPEC)
sys.modules.setdefault(_SPEC.name, rts)
_SPEC.loader.exec_module(rts)

RecountError = rts.RecountError

CHAINS = ("arbitrum-one", "optimism")
PAIR_CLASSES = ("owner_caused", "incomplete", "forged", "unresolved")
RECORD_CLASSES = ("registry_positive", "owner_sent", "allowance_spent", "stranger_zero_transfer",
                  "emitter_controlled", "unexplained", "no_receipt")
OWNER_CAUSED, FORGED, OWNER_SENT = "owner_caused", "forged", "owner_sent"
FLAG_COLUMNS = ("registry_positive", "e11_no_zero_records", "e11_state_change",
                "e11_state_consistent")
FILTERS = {"no_zero_records": "e11_no_zero_records", "state_change": "e11_state_change",
           "state_consistent": "e11_state_consistent", "strict": "registry_positive"}
RESTRICTED = ("E_minus", "E", "V_sent_registry")
ROW_KEYS = ("pair", "owner", "spender", "class", "registry", "r1", "r3")
COUNT_NAMES = ("forged_pairs_kept", "forged_pairs_in_its_output", "owner_caused_pairs_removed",
               "owner_caused_pairs_of_the_raw_output_missing_from_its_output")


# ---------------------------------------------------------------------------------------- records

@dataclass(frozen=True)
class Records:
    """The frame's record rows as arrays (one entry per row)."""
    cand: np.ndarray        # index of the candidate pair of the row
    owner_sent: np.ndarray  # record class is owner_sent
    registry: np.ndarray    # token of the record is in the registry
    r1: np.ndarray          # permit evidence
    r3: np.ndarray          # code evidence
    classes: dict           # record class -> number of rows


def _as_bool(v, what: str) -> bool:
    if isinstance(v, (bool, np.bool_)):
        return bool(v)
    if isinstance(v, (int, np.integer)) and int(v) in (0, 1):
        return bool(v)
    raise RecountError(f"{what} is not a boolean: {v!r}")


def _same_address(v, node_id: int, nodes: list) -> bool:
    if isinstance(v, (int, np.integer)) and not isinstance(v, (bool, np.bool_)):
        return int(v) == node_id
    if isinstance(v, str):
        return v.lower() == nodes[node_id]
    raise RecountError(f"row address of unexpected type: {v!r}")


def parse_records(raw: dict, f) -> Records:
    """Validate the rows and need_idx of the frame against the validated pairs `f`."""
    for k in ("rows", "need_idx"):
        if k not in raw:
            raise RecountError(f"frame key missing: {k}")
    p = int(f.o.size)
    need = np.asarray(raw["need_idx"], np.int64).ravel()
    if need.size and (need.min() < 0 or need.max() >= p):
        raise RecountError("need_idx out of the range of the candidate pairs")
    if np.unique(need).size != need.size:
        raise RecountError("need_idx is not unique")
    rows = list(raw["rows"])
    r = len(rows)
    cand = np.empty(r, np.int64)
    sent = np.empty(r, bool)
    reg = np.empty(r, bool)
    r1 = np.empty(r, bool)
    r3 = np.empty(r, bool)
    classes: dict = {}
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            raise RecountError(f"row {i} is not a mapping")
        for k in ROW_KEYS:
            if k not in row:
                raise RecountError(f"row {i} lacks key {k}")
        pv = row["pair"]
        if isinstance(pv, (bool, np.bool_)) or not isinstance(pv, (int, np.integer)):
            raise RecountError(f"row {i}: pair index not an integer: {pv!r}")
        pi = int(pv)
        if pi < 0 or pi >= need.size:
            raise RecountError(f"row {i}: pair index {pi} outside need_idx")
        c = int(need[pi])
        if not _same_address(row["owner"], int(f.o[c]), f.nodes):
            raise RecountError(f"row {i}: owner differs from its candidate pair")
        if not _same_address(row["spender"], int(f.s[c]), f.nodes):
            raise RecountError(f"row {i}: spender differs from its candidate pair")
        rc = str(row["class"])
        if rc not in RECORD_CLASSES:
            raise RecountError(f"row {i}: unknown record class {rc!r}")
        classes[rc] = classes.get(rc, 0) + 1
        cand[i] = c
        sent[i] = rc == OWNER_SENT
        reg[i] = _as_bool(row["registry"], f"row {i} registry")
        r1[i] = _as_bool(row["r1"], f"row {i} r1")
        r3[i] = _as_bool(row["r3"], f"row {i} r3")
    return Records(cand, sent, reg, r1, r3, dict(sorted(classes.items())))


def any_per_pair(p: int, cand: np.ndarray, rec_mask: np.ndarray) -> np.ndarray:
    out = np.zeros(p, bool)
    out[cand[rec_mask]] = True
    return out


# ------------------------------------------------------------------------------------------- arms

def check_columns(f) -> None:
    for name in FLAG_COLUMNS:
        if name not in f.cols:
            raise RecountError(f"column missing: {name}")
    for name in FLAG_COLUMNS + ("w1_allowance_spent_only",):
        bad = set(np.unique(f.cols[name]).tolist()) - {"0", "1"}
        if bad:
            raise RecountError(f"column {name} has values other than '0' and '1': {sorted(bad)}")
    for name in ("class", "e8_primary"):
        bad = set(np.unique(f.cols[name]).tolist()) - set(PAIR_CLASSES)
        if bad:
            raise RecountError(f"column {name} has unknown classes: {sorted(bad)}")


def arm_masks(f, rec: Records) -> dict:
    p = int(f.o.size)
    pos = f.cols["registry_positive"] == "1"
    e = f.cols["e8_primary"] == OWNER_CAUSED
    arms = {
        "E_minus": e & (f.cols["w1_allowance_spent_only"] != "1"),
        "E": e,
        "V_sent_registry": (pos
                            | any_per_pair(p, rec.cand, rec.owner_sent & rec.registry)
                            | any_per_pair(p, rec.cand, rec.r1)
                            | any_per_pair(p, rec.cand, rec.r3)),
    }
    for name, col in FILTERS.items():
        arms[name] = f.cols[col] == "1"
    return arms


def four_counts(mask: np.ndarray, kept: np.ndarray, forged: np.ndarray, oc: np.ndarray,
                raw_kept: np.ndarray) -> dict:
    """The four counts of section 4 for one arm (all arguments are masks over candidate pairs)."""
    if (kept & ~mask).any():
        raise RecountError("a kept pair is not in its arm")
    return {
        "forged_pairs_kept": int((mask & forged).sum()),
        "forged_pairs_in_its_output": int((kept & forged).sum()),
        "owner_caused_pairs_removed": int((oc & ~mask).sum()),
        "owner_caused_pairs_of_the_raw_output_missing_from_its_output":
            int((raw_kept & oc & ~kept).sum()),
    }


def recount(raw: dict, chain: str) -> dict:
    if chain not in CHAINS:
        raise RecountError(f"part 2 runs on {CHAINS} only, not {chain}")
    f = rts.build_frame(raw, chain)
    check_columns(f)
    rec = parse_records(raw, f)
    p = int(f.o.size)
    codes = rts.pair_codes(f.o, f.s, f.n)
    cls = f.cols["class"]
    forged = cls == FORGED
    oc = cls == OWNER_CAUSED

    def kept_mask(out) -> np.ndarray:
        return rts._member(codes, out.keys)

    raw_out = rts.heuristic(f.o, f.s, f.n)
    raw_kept = kept_mask(raw_out)
    oc_out = rts.heuristic(f.o[oc], f.s[oc], f.n)
    arms = arm_masks(f, rec)
    counts, sizes, comps = {}, {}, {}
    for name, m in arms.items():
        out = rts.heuristic(f.o[m], f.s[m], f.n)
        counts[name] = four_counts(m, kept_mask(out), forged, oc, raw_kept)
        sizes[name] = {"pairs": int(m.sum()), "output": out.summary()}
        comps[name] = rts.compare(out, oc_out)
    pos = f.cols["registry_positive"] == "1"
    return {
        "chain": chain,
        "status": "ok",
        "limit": rts.LIMIT,
        "arms": counts,
        "raw": {"pairs": p, "owner_caused_pairs": int(oc.sum()), "forged_pairs": int(forged.sum()),
                "classes": {c: int((cls == c).sum()) for c in PAIR_CLASSES},
                "output": raw_out.summary(),
                "owner_caused_pairs_kept_in_raw_output": int((raw_kept & oc).sum()),
                "forged_pairs_kept_in_raw_output": int((raw_kept & forged).sum())},
        "arm_sizes": sizes,
        "owner_caused_arm": {"pairs": int(oc.sum()), "output": oc_out.summary()},
        "comparisons_with_owner_caused_output": comps,
        "checks": {
            "V_sent_registry_pairs_outside_E_minus":
                int((arms["V_sent_registry"] & ~arms["E_minus"]).sum()),
            "E_minus_pairs_outside_V_sent_registry":
                int((arms["E_minus"] & ~arms["V_sent_registry"]).sum()),
        },
        "records": {"rows": int(rec.cand.size), "by_class": rec.classes,
                    "owner_sent_registry": int((rec.owner_sent & rec.registry).sum()),
                    "owner_sent_not_registry": int((rec.owner_sent & ~rec.registry).sum()),
                    "r1": int(rec.r1.sum()), "r3": int(rec.r3.sum()),
                    "on_registry_positive_pairs": int(pos[rec.cand].sum()) if rec.cand.size else 0},
    }


# ----------------------------------------------------------------------------------------- driver

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs-dir", default=str(rts.DEFAULT_RUNS))
    ap.add_argument("--frame", help="frame pickle (default <runs>/frames/<chain>_e11.pkl)")
    a = ap.parse_args(argv)
    t0 = time.time()
    frame = Path(a.frame) if a.frame else Path(a.runs_dir) / "frames" / rts.FRAME_FILES[a.chain]
    if not frame.is_file():
        raise RecountError(f"frame not found: {frame}")
    sha = rts.sha256_file(frame)
    side = frame.with_suffix(".json")
    side_sha = json.loads(side.read_text()).get("sha256") if side.is_file() else None
    if side_sha is not None and side_sha != sha:
        raise RecountError("frame SHA-256 differs from its sidecar")
    with open(frame, "rb") as fh:
        raw = pickle.load(fh)
    rep = recount(raw, a.chain)
    rep["inputs"] = {"frame": {"path": str(frame), "sha256": sha,
                               "sidecar_matches": None if side_sha is None else True}}
    rep["code_sha256"] = rts.sha256_file(Path(__file__).resolve())
    rep["shared_code"] = {"path": str(_SHARED_PATH), "sha256": rts.sha256_file(_SHARED_PATH)}
    rep["seconds"] = round(time.time() - t0, 1)
    Path(a.out).write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({"chain": a.chain, "status": "ok", "seconds": rep["seconds"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
