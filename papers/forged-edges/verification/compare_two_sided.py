"""Compare the independent recount of E15 (verification/rederive_two_sided_<chain>.json) with the
run of record (results/two_sided_<chain>_<window>.json), count by count.

Usage: compare_two_sided.py [chain ...]  (default: the chains whose run of record exists). Writes
verification/compare_two_sided.json and exits 1 on any difference or missing count.

Compared: transactions, the count of each first failing condition and of drawing transactions,
the drawing pairs; the pairs of the two-sided arm and the size of its output (pairs kept,
addresses, entities); the outputs of the reference arms; for each comparison the three shares,
the reading and the identical entities; the kept pairs of each reference output and how many are
in the two-sided arm; the size of N and its part with both accounts active in the cache; the pairs
and kept pairs per class. Not recounted: the second source (it is a check of the pull, made by the
run only).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHAINS = {"arbitrum-one": "w0-491701806", "optimism": "w0-155265270", "base": "w0-49743280"}
# run reason -> recount first failing condition
REASONS = {"status": "status", "input_longer": "input_longer_than_100_bytes",
           "input_malformed": "input_malformed", "zero_amount": "zero_amount", "self": "self",
           "logs_missing": "logs_missing", "no_matching_transfer": "no_matching_transfer"}
SHARES = ("pairs", "addresses", "entities")
OUTPUT_KEYS = ("pairs_kept", "addresses", "entities")


def compare(res: dict, rec: dict) -> list[tuple[str, object, object]]:
    rows = []

    def eq(name, a, b):
        rows.append((name, a, b))

    d, s3 = res["data"], rec["section3"]
    eq("transactions", d["transactions"], s3["transactions"])
    for run_key, rec_key in REASONS.items():
        eq(f"first failing {run_key}", d["by_reason"].get(run_key, 0),
           s3["first_failing"].get(rec_key, 0))
    eq("drawing transactions", d["by_reason"].get("draws", 0), s3["draws"])
    eq("drawing pairs", d["drawing_pairs"], s3["drawing_pairs"])

    s4 = rec["section4"]
    eq("two-sided arm pairs", res["two_sided"]["pairs"], s4["two_sided_arm_pairs"])
    for k in OUTPUT_KEYS:
        eq(f"two-sided output {k}", res["two_sided"]["output"][k], s4["two_sided_output"][k])
    eq("two-sided kept", res["two_sided"]["kept"], s4["two_sided_output"]["pairs_kept"])
    if set(res["comparisons"]) != set(s4["comparisons"]):
        eq("comparisons present", sorted(res["comparisons"]), sorted(s4["comparisons"]))
    for name, c in res["comparisons"].items():
        r = s4["comparisons"].get(name)
        if r is None:
            continue
        for sh in SHARES:
            eq(f"{name} {sh} share", round(c[f"{sh}_differing_share"], 12),
               round(r["shares"][sh], 12))
        eq(f"{name} reading", c["reading"], r["reading"])
        eq(f"{name} identical entities", c["entities_identical"], r["identical_entities"])
        ref = name.split("_vs_")[0]
        ks = res["kept_pairs_of_reference_in_two_sided"][ref]
        eq(f"{ref} kept pairs", ks["kept_pairs"], r["reference_kept_pairs"])
        eq(f"{ref} kept pairs in two-sided arm", ks["of_which_two_sided"],
           r["reference_kept_in_two_sided_arm"])
        eq(f"{ref} output entities", c["entities_first"], rec["arms"][ref]["output"]["entities"])
        eq(f"{ref} output pairs kept", ks["kept_pairs"], rec["arms"][ref]["output"]["pairs_kept"])
    s5 = rec["section5"]
    eq("N", res["set_n"]["pairs"], s5["N"])
    eq("N both active", res["set_n"]["both_known_active"], s5["N_both_active_in_cache"])
    s6 = rec["section6"]
    for cls in sorted(set(res["classes"]) | set(s6)):
        a = res["classes"].get(cls, {"pairs": 0, "kept": 0})
        b = s6.get(cls, {"two_sided_pairs": 0, "kept": 0})
        eq(f"class {cls} pairs", a["pairs"], b["two_sided_pairs"])
        eq(f"class {cls} kept", a["kept"], b["kept"])
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", nargs="*", help="default: every chain with a run of record")
    chains = ap.parse_args(argv).chain or [c for c, w in CHAINS.items()
                      if (ROOT / "results" / f"two_sided_{c}_{w}.json").is_file()]
    if not chains:
        raise SystemExit("no run of record found")
    path = ROOT / "verification" / "compare_two_sided.json"
    out = json.loads(path.read_text()) if path.is_file() else {}
    bad = 0
    for chain in chains:
        win = CHAINS[chain]
        res = json.loads((ROOT / "results" / f"two_sided_{chain}_{win}.json").read_text())
        rec = json.loads((ROOT / "verification" / f"rederive_two_sided_{chain}.json").read_text())
        if res.get("run_status") != "of record" or rec.get("status") != "ok":
            raise SystemExit(f"{chain}: not a run of record or recount not ok")
        if rec.get("chain") != chain or res.get("chain") != chain:
            raise SystemExit(f"{chain}: the files name another chain")
        rows = compare(res, rec)
        diff = [(n, a, b) for n, a, b in rows if a != b]
        bad += len(diff)
        out[chain] = {"compared": len(rows), "equal": len(rows) - len(diff),
                      "differences": [{"count": n, "run": a, "recount": b} for n, a, b in diff]}
        print(chain, len(rows) - len(diff), "of", len(rows), "equal")
    path.write_text(json.dumps(dict(sorted(out.items())), indent=1) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
