#!/usr/bin/env python3
"""Independent re-derivation of E12 (injection through accounts the injector controls).

Shares no code with `scripts/`: the heuristic (degree limit and connected components), the
prescriptions of Proposition 2 and the minimality search are written again here, with the standard
library and numpy only. Input: the arms (`<chain>_arms.npz`) and the evaluations
(`<chain>_cases.jsonl`) that `own_accounts.py --cases-out` writes outside the repository.

For every evaluation it recomputes, on the arm's candidate pairs:
  - the count and the records of channel O that Proposition 2 prescribes (remove: L + 1 - in(s)
    records from fresh owners to s; join: two records from one fresh owner to the smallest member of
    each side with in <= L - 1 that is not a labelled exchange; otherwise not achievable);
  - whether the prescribed records produce the change (sufficiency);
  - for the evaluations the script checked for minimality, whether any injection of fewer records
    (up to three for a case marked not achievable) over the same moves produces it.
Each must equal what the script recorded. Output: a JSON report with the counts of agreement.

Usage: python -I verification/rederive_own_accounts.py <chain> --cases-dir DIR --out FILE
Exit status 1 on any disagreement.
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np


class Arm:
    """Candidate pairs of one arm, their degrees, kept pairs and components."""

    def __init__(self, o, s, n, cap, not_spender):
        self.n, self.cap = int(n), int(cap)
        self.no_sp = np.asarray(not_spender, bool)
        self.o, self.s = np.asarray(o, np.int64), np.asarray(s, np.int64)
        self.out = Counter(self.o.tolist())
        self.inn = Counter(self.s.tolist())
        self.pairs = set(zip(self.o.tolist(), self.s.tolist()))
        self.kept = {(u, v) for u, v in self.pairs if self.out[u] <= cap and self.inn[v] <= cap}
        parent = {}

        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for u, v in self.kept:
            a, b = find(u), find(v)
            if a != b:
                parent[a] = b
        self.comp = {x: find(x) for x in parent}
        self.by_comp = defaultdict(list)
        for u, v in self.kept:
            self.by_comp[self.comp[u]].append((u, v))
        self.members = defaultdict(list)
        for x, c in self.comp.items():
            self.members[c].append(x)
        self.kept_out, self.kept_in = defaultdict(list), defaultdict(list)
        for u, v in self.kept:
            self.kept_out[u].append((u, v))
            self.kept_in[v].append((u, v))

    def may_spend(self, v):
        return v >= self.n or not self.no_sp[v]

    def room_in(self, v):
        return self.inn.get(v, 0) <= self.cap - 1 and self.may_spend(v)

    def after(self, records):
        """(kept pairs that leave, injected pairs that are kept) after adding the records."""
        new = []
        for u, v in records:
            if u != v and self.may_spend(v) and (u, v) not in self.pairs and (u, v) not in new:
                new.append((u, v))
        dout, din = Counter(u for u, _ in new), Counter(v for _, v in new)
        gone = set()
        for x, d in dout.items():
            if self.out.get(x, 0) <= self.cap < self.out.get(x, 0) + d:
                gone.update(self.kept_out.get(x, ()))
        for x, d in din.items():
            if self.inn.get(x, 0) <= self.cap < self.inn.get(x, 0) + d:
                gone.update(self.kept_in.get(x, ()))
        added = [(u, v) for u, v in new if self.out.get(u, 0) + dout[u] <= self.cap
                 and self.inn.get(v, 0) + din[v] <= self.cap]
        return gone, added

    def kept_after(self, records, pair):
        gone, added = self.after(records)
        return (pair in self.kept and pair not in gone) or pair in added

    def joined_after(self, records, x, y):
        """Are x and y in one entity after the records? A path can only use the components of
        x and y and the components that the change touches, so only those are searched."""
        gone, added = self.after(records)
        touched = {z for p in list(gone) + added for z in p}
        comps = {self.comp[z] for z in touched | {x, y} if z in self.comp}
        adj = defaultdict(list)
        for c in comps:
            for u, v in self.by_comp[c]:
                if (u, v) not in gone:
                    adj[u].append(v)
                    adj[v].append(u)
        for u, v in added:
            adj[u].append(v)
            adj[v].append(u)
        seen, stack = {x}, [x]
        while stack:
            z = stack.pop()
            if z == y:
                return x in adj
            for w in adj.get(z, ()):
                if w not in seen:
                    seen.add(w)
                    stack.append(w)
        return False


def sides(arm, case):
    x, y = case["target"]
    if case["change"] == "remove":
        return [x], [y], [x, y]
    ys = sorted(arm.members[arm.comp[y]])
    xs = sorted(arm.members[arm.comp[x]]) if case["change"] == "merge" else [x]
    return xs, ys, xs + ys


def prescribe(arm, case):
    x, y = case["target"]
    p = arm.n
    if case["change"] == "remove":
        k = arm.cap + 1 - arm.inn.get(y, 0)
        return k, [[p + j, y] for j in range(k)]
    xs, ys, _ = sides(arm, case)
    if arm.cap < 2:
        return None, []
    rx = [z for z in xs if arm.room_in(z)]
    ry = [z for z in ys if arm.room_in(z)]
    if rx and ry:
        return 2, [[p, rx[0]], [p, ry[0]]]
    return None, []


def achieved(arm, case, records):
    x, y = case["target"]
    recs = [tuple(r) for r in records]
    if case["change"] == "remove":
        return not arm.kept_after(recs, (x, y))
    return arm.joined_after(recs, x, y)


def smaller_exists(arm, case, k, bound):
    _, _, targets = sides(arm, case)
    places = list(range(arm.n, arm.n + max(bound, 0)))
    spenders = sorted(set(targets)) + places
    moves = [(u, v) for u in places for v in spenders if u != v and arm.may_spend(v)]
    for r in range(bound + 1):
        for inj in itertools.combinations(moves, r):
            if achieved(arm, case, inj):
                return True
    return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--cases-dir", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    t0 = time.time()
    d = np.load(Path(a.cases_dir) / f"{a.chain}_arms.npz")
    n, cap = int(d["n_nodes"]), int(d["cap"])
    arms = {}
    counts = Counter()
    disagree = []
    with open(Path(a.cases_dir) / f"{a.chain}_cases.jsonl") as fh:
        for line in fh:
            c = json.loads(line)
            if c["arm"] not in arms:
                arms[c["arm"]] = Arm(d[c["arm"] + "_o"], d[c["arm"] + "_s"], n, cap, d["not_spender"])
            arm = arms[c["arm"]]
            counts["evaluations"] += 1
            k, recs = prescribe(arm, c)
            same = (k == c["k"]) and (recs == c["injection"])
            counts["prescription_agrees" if same else "prescription_differs"] += 1
            if k is not None:
                suff = achieved(arm, c, recs)
                ok = suff == c["sufficient"] and suff
                counts["sufficiency_agrees" if ok else "sufficiency_differs"] += 1
            else:
                ok = True
            m = c.get("minimality", {})
            if m.get("checked"):
                found = smaller_exists(arm, c, k, m["bound"])
                okm = found == m["found_smaller"] and not found
                counts["minimality_agrees" if okm else "minimality_differs"] += 1
                ok = ok and okm
            if not (same and ok):
                disagree.append({"arm": c["arm"], "case": c["case"], "change": c["change"]})
    report = {"chain": a.chain, "counts": dict(counts), "disagreements": disagree[:50],
              "agree": not disagree, "seconds": round(time.time() - t0, 1)}
    Path(a.out).write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "disagreements"}))
    return 0 if not disagree else 1


if __name__ == "__main__":
    sys.exit(main())
