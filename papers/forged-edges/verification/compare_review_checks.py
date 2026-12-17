"""Compare the independent recount of E14 (verification/rederive_review_checks_<chain>.json) with
the run of record (results/review_checks_<chain>_*.json), count by count.

Usage: compare_review_checks.py  (all three chains). Writes
verification/compare_review_checks.json and exits 1 on any difference or missing count.
Compared: the arm outputs; for chains with E8 the three variants (pairs, pairs dropped, dropped
pairs kept in the E_minus output, output summary, the three shares and the reading against E_minus
and against no_forged_primary) and the counts beside them; the transaction counts of part 6; the
idempotence of the degree limit per arm; the labelled pairs per arm. Not recounted: the adjusted
Rand index and pairwise precision and recall (part 1), the Holm correction, the designator lookup.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHAINS = {"arbitrum-one": "w0-491701806", "optimism": "w0-155265270", "base": "w0-49743280"}
SHARES = ("pairs", "addresses", "entities")


def compare(res: dict, rec: dict) -> list[tuple[str, object, object]]:
    rows = []

    def eq(name, a, b):
        rows.append((name, a, b))

    for arm, summ in res["arm_outputs"].items():
        r = rec["arms"][arm]["output"]
        for k in ("pairs_kept", "addresses", "entities"):
            eq(f"arm {arm} {k}", summ[k], r[k])
    if "variants" in res:
        V, R = res["variants"], rec["section5"]
        eq("E_minus pairs", V["E_minus_pairs"], rec["arms"]["E_minus"]["pairs"])
        for name in ("V_sent_registry", "V_sig_registry", "V_no_code"):
            v, r = V[name], R["variants"][name]
            eq(f"{name} pairs", v["pairs"], r["pairs"])
            eq(f"{name} dropped", v["pairs_dropped"], r["pairs_dropped_from_E_minus"])
            eq(f"{name} dropped kept", v["dropped_pairs_kept_in_E_minus_output"],
               r["dropped_kept_in_E_minus_output"])
            for k in ("pairs_kept", "addresses", "entities"):
                eq(f"{name} output {k}", v["output"][k], r["output"][k])
            for against, rkey in (("against_E_minus", "vs_E_minus"),
                                  ("against_no_forged_primary", "vs_no_forged_primary")):
                for sh in SHARES:
                    eq(f"{name} {against} {sh}", round(v[against][f"{sh}_differing_share"], 12),
                       round(r[rkey]["shares"][sh], 12))
                eq(f"{name} {against} reading", v[against]["reading"], r[rkey]["reading"])
        c = V["counts"]
        eq("only sent other", c["only_sent_on_other_tokens"], R["sent_nonregistry_only"]["pairs"])
        eq("only sent other kept", c["only_sent_on_other_tokens_kept_in_output"],
           R["sent_nonregistry_only"]["kept_in_E_minus_output"])
        eq("only sig", c["only_sig"], R["sig_only"]["pairs"])
        eq("only sig kept", c["only_sig_kept_in_output"], R["sig_only"]["kept_in_E_minus_output"])
        for k in ("registry_nonzero", "registry_zero_only", "other_token_only", "mixed"):
            eq(f"only sig {k}", c["only_sig_split"][k], R["sig_only"]["split"][k]["pairs"])
    t, s6 = res["account_abstraction"]["transactions"], rec["section6"]
    for a, b in (("forged_records", "forged_records"), ("no_body", "no_body"),
                 ("type_4", "type_0x4"), ("to_entry_point", "entry_point")):
        eq(f"part 6 {a}", t[a], s6[b])
    for arm, v in res["degree_limit_applied_again"].items():
        eq(f"limit {arm}", v == "idempotent", rec["section7"]["arms"][arm]["idempotent"])
    for arm, v in res["labels"]["by_arm"].items():
        r = rec["section8"]["arms"][arm]
        eq(f"labels {arm} pairs", v["pairs_with_both_ends_in_clusters"], r["pairs_both_labelled"])
        eq(f"labels {arm} same", v["same_cluster"], r["same_label"])
        eq(f"labels {arm} different", v["different_clusters"], r["different_labels"])
    eq("labels reading", res["labels"]["reading"], rec["section8"]["reading"])
    return rows


def main() -> int:
    out, bad = {}, 0
    for chain, win in CHAINS.items():
        res = json.loads((ROOT / "results" / f"review_checks_{chain}_{win}.json").read_text())
        rec = json.loads((ROOT / "verification" / f"rederive_review_checks_{chain}.json").read_text())
        if res.get("run_status") != "of record" or rec.get("status") != "ok":
            raise SystemExit(f"{chain}: not a run of record or recount not ok")
        rows = compare(res, rec)
        diff = [(n, a, b) for n, a, b in rows if a != b]
        bad += len(diff)
        out[chain] = {"compared": len(rows), "equal": len(rows) - len(diff),
                      "differences": [{"count": n, "run": a, "recount": b} for n, a, b in diff]}
        print(chain, len(rows) - len(diff), "of", len(rows), "equal")
    (ROOT / "verification" / "compare_review_checks.json").write_text(json.dumps(out, indent=1) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
