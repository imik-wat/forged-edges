"""E16 part 5 (c): compare the two separate checklist readings of the registry code units.

Purpose: read `results/e16_reading_A.json` and `results/e16_reading_B.json` (the answers of the two
readings, copied unchanged from their working directories), check that both cover exactly the
units of `results/e16_reading_targets.json`, and count per question and reader the answers, the
units on which the readers agree, and the disagreements. Also counts the units whose source was
taken from Sourcify rather than Blockscout (design section 9, change 4), as stated by either reader.

Output: `results/e16_reading_comparison.json`. Pure apart from reading and writing these files.
The same comparison of the readings of the code that the upgraded tokens ran before (post hoc)
reads and writes the files of `SETS["upgrade_history"]`. The file names are literal
constants so that the release builder finds them in this source.
Usage: round5_reading_compare.py [--set e16|upgrade_history] (default e16).
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QUESTIONS = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6")
# (targets, reading A, reading B, comparison), all in results/
SETS = {"e16": ("e16_reading_targets.json", "e16_reading_A.json", "e16_reading_B.json",
                "e16_reading_comparison.json"),
        "upgrade_history": ("upgrade_history_targets.json", "upgrade_history_reading_A.json",
                            "upgrade_history_reading_B.json",
                            "upgrade_history_reading_comparison.json")}
ANSWERS = ("yes", "no", "unclear")


class ReadingError(RuntimeError):
    pass


def keyed(reading: dict) -> dict[tuple[str, str], dict]:
    out = {}
    for t in reading["targets"]:
        k = (t["chain"], t["address"].lower())
        if k in out:
            raise ReadingError(f"unit read twice: {k}")
        for q in QUESTIONS:
            a = t["answers"][q]["answer"]
            if a not in ANSWERS:
                raise ReadingError(f"{k} {q}: answer {a!r}")
            if not t["answers"][q].get("evidence") and a != "unclear":
                raise ReadingError(f"{k} {q}: answer without evidence")
        out[k] = t
    return out


SOURCE_FIELDS = ("source_origin", "source_of_code")    # the field each reading used


def from_sourcify(t: dict) -> bool:
    """Whether the reader states Sourcify as the source of the unit's code (in the field it used
    for the source). Raises if the unit names no source."""
    vals = [str(t[f]).lower() for f in SOURCE_FIELDS if t.get(f)]
    if not vals:
        raise ReadingError(f"{t.get('chain')} {t.get('address')}: no source stated")
    return any("sourcify" in v for v in vals)


def compare(a: dict, b: dict, units: set) -> dict:
    """Pure."""
    ka, kb = keyed(a), keyed(b)
    if set(ka) != units or set(kb) != units:
        raise ReadingError("a reading does not cover exactly the units of the target file")
    per_q, dis = {}, []
    for q in QUESTIONS:
        ca = Counter(ka[k]["answers"][q]["answer"] for k in ka)
        cb = Counter(kb[k]["answers"][q]["answer"] for k in kb)
        agree = sum(ka[k]["answers"][q]["answer"] == kb[k]["answers"][q]["answer"] for k in units)
        per_q[q] = {"A": {x: ca.get(x, 0) for x in ANSWERS}, "B": {x: cb.get(x, 0) for x in ANSWERS},
                    "units_agreeing": agree,
                    "agreed": {x: sum(ka[k]["answers"][q]["answer"] == x ==
                                      kb[k]["answers"][q]["answer"] for k in units)
                               for x in ANSWERS}}
        for k in sorted(units):
            x, y = ka[k]["answers"][q]["answer"], kb[k]["answers"][q]["answer"]
            if x != y:
                dis.append({"chain": k[0], "address": k[1], "question": q, "A": x, "B": y,
                            "note_A": ka[k]["answers"][q].get("note"),
                            "note_B": kb[k]["answers"][q].get("note")})
    n = len(units) * len(QUESTIONS)
    return {"units": len(units), "answers_each": n, "answers_agreeing": n - len(dis),
            "disagreements": dis, "by_question": per_q,
            "units_from_sourcify": {"A": sum(from_sourcify(ka[k]) for k in units),
                                    "B": sum(from_sourcify(kb[k]) for k in units)}}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--set", choices=sorted(SETS), default="e16",
                    help="which readings to compare (default: those of E16)")
    a_ = ap.parse_args(argv)
    res = ROOT / "results"
    targets_name, a_name, b_name, out_name = SETS[a_.set]
    targets = json.loads((res / targets_name).read_text())
    units = {(u["chain"], u["address"].lower()) for u in targets["units"]}
    a = json.loads((res / a_name).read_text())
    b = json.loads((res / b_name).read_text())
    out = compare(a, b, units)
    (res / out_name).write_text(json.dumps(out, indent=1) + "\n")
    print(out["answers_agreeing"], "of", out["answers_each"], "answers agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
