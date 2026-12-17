"""Compare the separate recounts of E16 parts 1 and 2 with the runs of record, count by count.

Usage: compare_round5.py prefix|rows [chain ...]  (default: every chain whose run of record and
recount both exist). Writes verification/compare_round5_<part>.json and exits 1 on any difference,
on a recount whose status is not "ok", or on a run that is not of record.

Part 1 (`prefix`): results/e16_prefix_<chain>_<window>.json against
verification/rederive_two_sided_prefix_<chain>.json (recount run with --ignore-trailing-input).
Every count compared for E15 by compare_two_sided.compare, plus the inputs cut to the call, the
pairs added to the E15 arm, and the output of the variant against the E15 output (three shares,
reading, identical entities).

Part 2 (`rows`): results/e16_rows_<chain>_<window>.json against
verification/rederive_round5_rows_<chain>.json. For E_minus, E and V_sent_registry: the four counts
of the filter table, and the comparison of the arm's output with the owner-caused output (three
shares, reading, identical entities).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import compare_two_sided as cts  # noqa: E402

WINDOWS = cts.CHAINS
SHARES = cts.SHARES
ROW_ARMS = ("E_minus", "E", "V_sent_registry")
ROW_KEYS = ("forged_pairs_kept", "forged_pairs_in_its_output", "owner_caused_pairs_removed",
            "owner_caused_pairs_of_the_raw_output_missing_from_its_output")
PARTS = {
    "prefix": ("e16_prefix_{c}_{w}.json", "rederive_two_sided_prefix_{c}.json"),
    "rows": ("e16_rows_{c}_{w}.json", "rederive_round5_rows_{c}.json"),
}


def _comparison(rows: list, name: str, run_cmp: dict, rec_cmp: dict) -> None:
    for sh in SHARES:
        rows.append((f"{name} {sh} share", round(run_cmp[f"{sh}_differing_share"], 12),
                     round(rec_cmp["shares"][sh], 12)))
    rows.append((f"{name} reading", run_cmp["reading"], rec_cmp["reading"]))
    rows.append((f"{name} identical entities", run_cmp["entities_identical"],
                 rec_cmp["identical_entities"]))


def compare_prefix(res: dict, rec: dict) -> list[tuple[str, object, object]]:
    if rec.get("condition") != "ignore_trailing_input":
        raise SystemExit("the recount was not run with --ignore-trailing-input")
    rows = cts.compare(res, rec)
    rows.append(("inputs cut to the call", res["data"]["inputs_cut_to_the_call"],
                 rec["section3"]["inputs_cut_to_the_call"]))
    ae = rec["against_exact"]
    rows.append(("pairs added to the E15 arm", res["pairs_added_to_the_e15_arm"], ae["pairs_added"]))
    rows.append(("pairs lost from the E15 arm", 0, ae["pairs_lost"]))
    _comparison(rows, "E15 output vs variant output", res["against_e15_of_record"],
                ae["exact_output_vs_variant_output"])
    return rows


def compare_rows(res: dict, rec: dict) -> list[tuple[str, object, object]]:
    rows = []
    for arm in ROW_ARMS:
        a, b = res["arms"][arm], rec["arms"][arm]
        for k in ROW_KEYS:
            rows.append((f"{arm} {k}", a[k], b[k]))
        _comparison(rows, f"{arm} vs owner_caused", a["against_owner_caused"],
                    rec["comparisons_with_owner_caused_output"][arm])
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("part", choices=sorted(PARTS))
    ap.add_argument("chain", nargs="*", help="default: every chain with a run and a recount")
    a = ap.parse_args(argv)
    part, chains = a.part, a.chain
    run_t, rec_t = PARTS[part]

    def files(c):
        w = WINDOWS[c]
        return ROOT / "results" / run_t.format(c=c, w=w), HERE / rec_t.format(c=c)

    if not chains:
        chains = [c for c in WINDOWS if all(p.is_file() for p in files(c))]
    if not chains:
        raise SystemExit("no pair of run and recount found")
    path = HERE / f"compare_round5_{part}.json"
    out = json.loads(path.read_text()) if path.is_file() else {}
    bad = 0
    for chain in chains:
        run_p, rec_p = files(chain)
        res, rec = json.loads(run_p.read_text()), json.loads(rec_p.read_text())
        if res.get("run_status") != "of record" or rec.get("status") != "ok":
            raise SystemExit(f"{chain}: not a run of record or recount not ok")
        if res.get("chain") != chain or rec.get("chain") != chain:
            raise SystemExit(f"{chain}: the files name another chain")
        rows = compare_prefix(res, rec) if part == "prefix" else compare_rows(res, rec)
        diff = [(n, a, b) for n, a, b in rows if a != b]
        bad += len(diff)
        out[chain] = {"compared": len(rows), "equal": len(rows) - len(diff),
                      "differences": [{"count": n, "run": a, "recount": b} for n, a, b in diff]}
        print(part, chain, len(rows) - len(diff), "of", len(rows), "equal")
    path.write_text(json.dumps(dict(sorted(out.items())), indent=1) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
