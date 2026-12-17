#!/usr/bin/env python3
"""Independent re-derivation of the run of record of `scripts/limit_sensitivity.py` (E9).

Purpose
-------
`limit_sensitivity.py` builds the attribution's pair classes with the code of
`scripts/approval_attribution.py` and clusters three arms at the degree limits 5, 10, 20 and 50.
Its only guard is equality with the attribution artefact at the limit of ten. The counts at the
other limits are derived again here by code that imports nothing from `papers/forged-edges/scripts`.
It reuses the pure functions of `verification/rederive_attribution.py` (the chunk scan, the record
kind, the pair class, the union-find), which were written from the rule text of the two script
headers on 2026-11-18 and agreed with the Arbitrum run of record on 56 of 56 counts. The limit is
an argument here, and the arms, comparisons and effects are written from the rule text of the
header of `limit_sensitivity.py`, not from its code.

What is shared with the scripts (inputs, taken as data)
------------------------------------------------------
The Approval chunks, the account kinds in `data/account_status/<chain>.json`, the token registry
(`analysis/src/registry.py`), the pinned exchange list (parsed by `rederive_attribution.py`'s own
expression) and the receipts cached in `data/receipts/<chain>.jsonl`. A defect in one of these
inputs is NOT detected by this script.

Compared at each limit (with the artefact's `at_limit`): for each arm the candidate pairs, kept
pairs, clustered addresses, entities and the owners and spenders over the limit; for both
comparisons the pairs only in either arm, the identical entities and the three shares (to twelve
decimals); the forged pairs kept or removed by which limit; the pairs that forged pairs push out
of the output and how many the owner caused; the raw entities that meet several no_forged
entities; the unresolved pairs in the raw output. Once for all limits: the pair classes.
Outputs: `verification/rederive_limits_<chain>.json` (counts and agreement, no address).
Failure modes: a missing input raises; a pair without a record raises (the scripts call it
unresolved, the shared `pair_class` would call it forged); exit status 1 if any count disagrees.
Complexity: one pass over the logs; memory in proportion to the rows between two active
externally owned accounts; one clustering per arm and limit.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import rederive_attribution as ra  # noqa: E402

FE, REPO = ra.FE, ra.REPO
LIMITS = (5, 10, 20, 50)
ARMS = ("raw", "no_forged", "owner_caused")
REGISTRY_CONFIG = ra.REGISTRY_CONFIG          # E18 (Ethereum): a registry file of this tree
PAIRS_OF = {"raw_vs_no_forged": ("raw", "no_forged"), "raw_vs_owner_caused": ("raw", "owner_caused")}


def classes(chain: str, workers: int) -> dict:
    """Candidate pairs and the class of each, from the rule text (as `rederive_attribution`)."""
    import pyarrow as pa
    sys.path.insert(0, str(REPO / "analysis"))
    from src.registry import load_token_registry

    registry = {"0x" + a.lower().removeprefix("0x")
                for a in load_token_registry(chain, REGISTRY_CONFIG.get(chain)).legit_addresses}
    status = json.loads((FE / "data" / "account_status" / f"{chain}.json").read_text())["status"]
    active = sorted(a.lower()[2:] for a, k in status.items() if k == "a")
    sql = (FE / "data" / "labels" / "dune-spellbook" / "cex_evms_addresses.sql").read_text()
    exchanges = {a.lower()[2:] for a in re.findall(r"\(\s*(0x[0-9a-fA-F]{40})\s*,", sql)}
    chunks = sorted(p for p in (REPO / "data" / "raw" / "hypersync_approvals" / chain).glob("chunk_*")
                    if (p / "_DONE").exists() and (p / "logs.parquet").exists())
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=workers, initializer=ra._init, initargs=(active,)) as pool:
        parts = list(pool.map(ra.scan, [str(c / "logs.parquet") for c in chunks]))
    table = pa.concat_tables([p[3] for p in parts]).combine_chunks()
    col = {name: table.column(name).to_pylist() for name in table.column_names}
    n = table.num_rows
    print(f"scanned {len(chunks)} chunks, {n:,} rows between two active EOAs, "
          f"{time.time() - t0:.0f}s", flush=True)
    positive: dict = {}
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        positive[key] = positive.get(key, False) or (col["token"][i] in registry and not col["zero"][i])
    cand = {p for p in positive if p[1] not in exchanges}
    without = {p for p in cand if not positive[p]}
    receipts = {}
    with open(FE / "data" / "receipts" / f"{chain}.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                d = json.loads(line)
                receipts[d["tx"].lower()] = d["receipt"]
    kinds: dict = {p: [] for p in without}
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        if key in kinds:
            kinds[key].append(ra.record_kind(key[0], col["token"][i] in registry, col["zero"][i],
                                             int(col["li"][i]), col["token"][i],
                                             receipts.get(col["tx"][i])))
    empty = [p for p, ks in kinds.items() if not ks]
    if empty:
        raise RuntimeError(f"{len(empty)} candidate pairs without a record; refusing to class them")
    cls = {p: "owner_caused" for p in cand - without}
    cls.update({p: ra.pair_class(ks) for p, ks in kinds.items()})
    return {"cand": cand, "cls": cls, "chunks": len(chunks), "rows_between_active_eoas": n}


def arm(pairs: set, limit: int) -> dict:
    """The heuristic at `limit`: a pair is kept if its owner names at most `limit` spenders and
    its spender is named by at most `limit` owners, both counted on `pairs`."""
    per_spender, per_owner = Counter(s for _, s in pairs), Counter(o for o, _ in pairs)
    kept = {(o, s) for o, s in pairs if per_spender[s] <= limit and per_owner[o] <= limit}
    ents = ra.entities(kept)
    return {"candidates": len(pairs), "kept": kept, "entities": ents,
            "addresses": {a for p in kept for a in p},
            "spenders_over_limit": sum(1 for v in per_spender.values() if v > limit),
            "owners_over_limit": sum(1 for v in per_owner.values() if v > limit)}


def at_limit(cand: set, cls: dict, limit: int) -> dict:
    forged = {p for p in cand if cls[p] == "forged"}
    arms = {"raw": arm(cand, limit), "no_forged": arm(cand - forged, limit),
            "owner_caused": arm({p for p in cand if cls[p] == "owner_caused"}, limit)}
    per_spender, per_owner = Counter(s for _, s in cand), Counter(o for o, _ in cand)
    raw, nf = arms["raw"], arms["no_forged"]
    pushed_out = nf["kept"] - raw["kept"]
    nf_of = {a: k for k, e in enumerate(nf["entities"]) for a in e}
    meeting = sum(1 for g in raw["entities"] if len({nf_of[a] for a in g if a in nf_of}) >= 2)
    return {
        "arms": {name: {k: (len(v) if isinstance(v, set) else v) for k, v in a.items()}
                 for name, a in arms.items()},
        "comparisons": {name: ra.shares(arms[x], arms[y]) for name, (x, y) in PAIRS_OF.items()},
        "forged_kept_in_raw": len(forged & raw["kept"]),
        "forged_removed_spender_over": sum(1 for o, s in forged if per_spender[s] > limit),
        "forged_removed_only_owner_over": sum(1 for o, s in forged
                                              if per_spender[s] <= limit and per_owner[o] > limit),
        "pushed_out": len(pushed_out),
        "pushed_out_owner_caused": sum(1 for p in pushed_out if cls[p] == "owner_caused"),
        "raw_entities_meeting_several_no_forged": meeting,
        "unresolved_in_raw": sum(1 for p in raw["kept"] if cls[p] == "unresolved"),
    }


def compare(mine: dict, art: dict) -> dict:
    """(name, this script, artefact, equal) for every count both sides hold."""
    rows = [(f"pairs.{c}", mine["pairs_by_class"].get(c, 0), v) for c, v in art["pairs"].items()]
    for key, a in art["at_limit"].items():
        m = mine["at_limit"][key]
        for name in ARMS:
            for mk, ak in (("candidates", "pairs_between_active_eoas"), ("kept", "pairs_kept"),
                           ("addresses", "addresses"), ("entities", "entities"),
                           ("spenders_over_limit", "spenders_over_limit"),
                           ("owners_over_limit", "owners_over_limit")):
                rows.append((f"L{key}.{name}.{mk}", m["arms"][name][mk], a["arms"][name][ak]))
        for name in PAIRS_OF:
            for k in ("pairs_only_in_first", "pairs_only_in_second", "entities_identical"):
                rows.append((f"L{key}.{name}.{k}", m["comparisons"][name][k], a["comparisons"][name][k]))
            for k in ("pairs_differing_share", "addresses_differing_share", "entities_differing_share"):
                rows.append((f"L{key}.{name}.{k}", round(m["comparisons"][name][k], 12),
                             round(a["comparisons"][name][k], 12)))
        f, e = a["forged_pairs"], a["effects"]
        rows += [(f"L{key}.forged_kept_in_raw", m["forged_kept_in_raw"], f["kept_in_raw"]),
                 (f"L{key}.forged_removed_spender_over", m["forged_removed_spender_over"],
                  f["removed_because_the_spender_is_over_the_limit"]),
                 (f"L{key}.forged_removed_only_owner_over", m["forged_removed_only_owner_over"],
                  f["removed_because_only_the_owner_is_over_the_limit"]),
                 (f"L{key}.pushed_out", m["pushed_out"], e["pairs_removed_from_the_output_by_forged_pairs"]),
                 (f"L{key}.pushed_out_owner_caused", m["pushed_out_owner_caused"], e["of_which_owner_caused"]),
                 (f"L{key}.raw_entities_meeting_several_no_forged",
                  m["raw_entities_meeting_several_no_forged"],
                  e["raw_entities_holding_several_no_forged_entities"]),
                 (f"L{key}.unresolved_in_raw", m["unresolved_in_raw"],
                  a["unresolved_pairs"]["in_the_raw_output"])]
    table = [{"count": n, "rederived": m, "artefact": a, "equal": m == a} for n, m, a in rows]
    return {"compared": len(table), "equal": sum(r["equal"] for r in table),
            "differing": [r for r in table if not r["equal"]], "table": table}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--window", required=True, help="e.g. w0-491701806")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(argv)
    art = json.loads((FE / "results" / f"limit_sensitivity_{a.chain}_{a.window}.json").read_text())
    if [int(k) for k in art["at_limit"]] != list(LIMITS):
        raise RuntimeError(f"artefact limits {list(art['at_limit'])} are not {list(LIMITS)}")
    c = classes(a.chain, a.workers)
    mine = {"pairs_by_class": dict(Counter(c["cls"].values())),
            "at_limit": {str(L): at_limit(c["cand"], c["cls"], L) for L in LIMITS}}
    out = {"what": "independent re-derivation of the run of record of limit_sensitivity.py; "
                   "see the script header",
           "artefact": art["manifest"]["generated_utc"],
           "inputs": {"chunks": c["chunks"], "rows_between_active_eoas": c["rows_between_active_eoas"]},
           "pairs_by_class": mine["pairs_by_class"],
           "agreement": compare(mine, art),
           "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (HERE / f"rederive_limits_{a.chain}.json").write_text(json.dumps(out, indent=1) + "\n")
    g = out["agreement"]
    print(f"agreement: {g['equal']} of {g['compared']} counts equal", flush=True)
    return 1 if g["differing"] else 0


if __name__ == "__main__":
    sys.exit(main())
