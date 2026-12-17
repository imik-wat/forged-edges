#!/usr/bin/env python3
"""Which tokens and how many sending accounts carry the no-forged comparison (E13, part 5): a
description added after the results of record were read.

Purpose: the run of record (`reference_checks.py`) reports, for each chain, how many sending
accounts and how many tokens change the reading of the no-forged comparison when their forged
records are left out, but not which ones. This script repeats the same leave-one-out with the same
functions on the same frame and names the tokens (public contracts; registry symbol where there is
one). Accounts are not named: it gives only how many forged pairs the accounts that change the
reading return. It has no reading of its own and is labelled post hoc in its output.
Inputs: the frame of `pair_frame.py`, `results/approval_attribution_<chain>_w0-*.json`,
`analysis/config/tokens.json`, and the E13 artefact of record, whose concentration block must be
reproduced (else ReferenceGroupsError).
Output: `results/reference_groups_<chain>_w<from>-<to>.json`.
Side effects: writes that file. No network.
Complexity: one run of the heuristic per sending account and per token.
Usage: python -I scripts/reference_groups.py <chain>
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
import pair_frame as pf  # noqa: E402
import reference_checks as rc  # noqa: E402
import self_authorization as sa  # noqa: E402


class ReferenceGroupsError(RuntimeError):
    """The repeat does not reproduce the run of record."""


def per_group(o, s, n, forged, raw_h, groups: dict) -> dict:
    """Reading and shares of the no-forged comparison with each group's forged pairs returned."""
    out = {}
    for key, idx in sorted(groups.items()):
        keep = ~forged
        keep = keep.copy()
        keep[np.fromiter(idx, np.int64)] = True
        c = sa.compare(raw_h, sa.heuristic(o[keep], s[keep], n), n)
        out[key] = {"pairs_returned": len(idx), "reading": c["reading"],
                    "shares": dict(zip(rc.SHARE_NAMES, rc.shares_of(c)))}
    return out


def describe(frame: dict, attribution: dict, record: dict, symbols: dict) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    forged = pf.column(frame, "class") == rc.FORGED
    raw_h = sa.heuristic(o, s, n)
    recs = rc.forged_records(frame)
    by_sender: dict = {}
    by_token: dict = {}
    for r in recs:
        by_sender.setdefault(r["sender"], set()).add(r["i"])
        by_token.setdefault(r["token"], set()).add(r["i"])
    acc = per_group(o, s, n, forged, raw_h, by_sender)
    tok = per_group(o, s, n, forged, raw_h, by_token)
    want = record["concentration"]
    for name, got in (("accounts", acc), ("tokens", tok)):
        changing = sum(1 for v in got.values() if v["reading"] != "moves")
        if (len(got) != want[name]["groups"]
                or changing != want[name]["groups_changing_the_reading"]):
            raise ReferenceGroupsError(f"{name}: does not reproduce the run of record")
    tokens = [{"token": t.lower(), "symbol": symbols.get(t.lower()), "forged_records":
               sum(1 for r in recs if r["token"] == t), **v} for t, v in tok.items()]
    tokens.sort(key=lambda x: -x["pairs_returned"])
    changing_acc = sorted((v for v in acc.values() if v["reading"] != "moves"),
                          key=lambda v: -v["pairs_returned"])
    return {"post_hoc": True,
            "note": "description added after the results of record were read; no reading",
            "tokens": tokens,
            "accounts_changing_the_reading": {
                "count": len(changing_acc), "of": len(acc),
                "pairs_returned": [v["pairs_returned"] for v in changing_acc],
                "readings": [v["reading"] for v in changing_acc]},
            "forged_pairs": int(forged.sum())}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=rc.CHAINS)
    ap.add_argument("--results-dir", default=str(HERE.parent / "results"))
    a = ap.parse_args(argv)
    t0 = time.time()
    results = Path(a.results_dir)
    frame, frame_sha = pf.load(a.chain, with_e11=a.chain in rc.E11_CHAINS, artefacts_dir=results)
    attribution = json.loads(rc.find_artefact(results, "approval_attribution", a.chain).read_text())
    rec_path = rc.find_artefact(results, "reference", a.chain)
    record = json.loads(rec_path.read_text())
    if record.get("run_status") != "of record":
        raise ReferenceGroupsError(f"{rec_path.name} is not a run of record")
    out = describe(frame, attribution, record, rc.registry_symbols(a.chain))
    out |= {"chain": a.chain, "window": {"blocks": frame["window"]},
            "validation": {"ok": True, "reproduces": rec_path.name},
            "manifest": {"frame_sha256": frame_sha, "record_sha256": pf.sha256_file(rec_path),
                         "code_sha256": {p: pf.sha256_file(HERE / p) for p in
                                         ("reference_groups.py", "reference_checks.py")},
                         "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
            "seconds": round(time.time() - t0, 1)}
    w = frame["window"]
    name = f"reference_groups_{a.chain}_w{w[0]}-{w[1]}.json"
    (results / name).write_text(json.dumps(out, indent=1, default=int) + "\n")
    print(f"{a.chain}: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
