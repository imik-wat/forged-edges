#!/usr/bin/env python3
"""Records that the named owner did not cause, injected into the candidate pairs of the run of
record: how many it takes to change the output of the self-authorization heuristic (E7, part 1).

Design: `docs/EXPERIMENT_INJECTION.md` (sections 3 and 8, fixed and amended on 2026-11-19 before
this script was written). Offline: nothing is sent to any chain.

What is acted on
----------------
The candidate pairs of `self_authorization.candidates` with their classes by the rules of
`approval_attribution.py`, rebuilt from the account-kind and receipt caches. The rebuilt counts
must equal the attribution artefact of the same window. Injected records add pairs; accounts the
injection needs are placeholders, node ids from `n_nodes` upward, assumed to be active EOAs and
not exchanges.

Channels
--------
S  a zero-value `transferFrom` on a registry token: owner any node, spender a placeholder (the
   account that sent the call); the pair is `forged`.
T  a token contract of the injector's own: any owner, any spender; the pair is `unresolved`.
One record adds one pair; a record that repeats an existing pair adds nothing.

Changes and the formulas tested (stated in `docs/formal_counts.tex`; G4)
-------------------------------------------------------------------------------
L = DEGREE_CAP = 10; out(x), in(x) on the candidate set; a node "has room out" if out(x) <= L-1.
join(X, Y): some node of X ends in the entity of some node of Y. Attach: X = {an address outside
the output}, Y = an entity. Merge: X, Y = two entities.
  S: k = 2 if some x in X and some y in Y have room out: (x, P), (y, P). Otherwise not
     achievable.
  T: k = 1 if (x room out and y room in): (x, y), or (x room in and y room out): (y, x);
     else k = 2 if both have room out: (x, P), (y, P), or both room in: (P, x), (P, y);
     otherwise not achievable.
  At L = 1 (`docs/formal_counts.tex`, Theorem 3): S never; T only the count 1.
  A labelled exchange among the accounts has no room in (the exchange filter drops a pair that
  names it as spender).
remove(o, s), a kept pair:
  S: k = L + 1 - out(o): (o, P1) ... (o, Pk).
  T: k = L + 1 - max(out(o), in(s)), on the end with the larger degree (o on a tie).
A node is chosen as the smallest id that meets the condition. A merge is read on the members
with the smallest ids of the two entities (they must end in one entity); an attach on the
outside address and the sampled member of the entity.

Checks per case (design section 3.4)
------------------------------------
sufficiency   every case: the prescribed injection is added to the full candidate set and
              `self_authorization.heuristic` runs again; the change must appear. The fast local
              evaluator below must give the same answer and the same collateral (else the case
              fails).
minimality    join cases whose entities have at most ten members, and removal with k - 1 <= 3:
              every injection of 0 .. k-1 records over the moves of the channel among the target
              nodes and k-1 placeholders is evaluated (local evaluator), and none may produce the
              change. Not achievable: every injection of up to 3 records, or fewer if the number
              of injections exceeds MAX_INJECTIONS, and the bound reached is recorded. Every
              SPOT_EVERY-th checked case also evaluates one random move set with the full
              heuristic and compares.
owner_caused  the arm takes pairs of class owner_caused only, so it admits no injected pair; the
              script counts what the arm admitted and, every SPOT_EVERY-th case, reruns the
              heuristic on that arm. Unchanged by construction; the check confirms the code path.
Collateral (reported, no reading): kept pairs other than the target, and addresses, that leave
the raw output with the prescribed injection.

Baselines of E11 (design section 8, entry of 2026-12-03)
--------------------------------------------------------
The candidate pairs that each filter of `defence_baselines.py` keeps are rebuilt offline with its
functions (record values from the logs, allowances from its state cache) and must equal the E11
artefact of the same window. Each arm receives the records of the prescribed injection that its
rule admits (BASELINE_ADMITS):
  S  a zero-value Approval of a registry token; the allowance of (owner, placeholder) is zero
     before and after its block: strict, no_zero_records and state_change drop it,
     state_consistent keeps it.
  T  a token whose code the injector writes, its allowance function included: strict drops it,
     the other three keep it.
Per arm, the script counts the cases in which the arm admitted a record, in which its kept pairs
change, in which the change of the case already holds in the arm without the records, and in
which it appears (does not hold before, holds after). The change is read on the target nodes of
the raw case, not on the arm's own entities. No reading; the injection is the one prescribed for
the raw arm, never searched for the arm. In every SPOT_EVERY-th sampled case that has an
injection, the arm is also evaluated with the full heuristic; a disagreement fails validation.
Assumed: an S record exists only on registry tokens whose transferFrom emits an Approval of the
remaining allowance; the token of a T record exists before the record's block, so that its
allowance answers at the block before.

Readings, fixed in the design before this script
------------------------------------------------
G4 passes if no case fails sufficiency and no checked case fails minimality. C4 holds on the
sample if the owner_caused output never changes. Before the formulas have passed an independent
check a run is a pilot (`_PILOT`); `--of-record` needs `--formal-check <report>`, whose sha256
is recorded.

Inputs/outputs: as `approval_attribution.py` (offline caches), plus the allowance cache of
`defence_baselines.py` (`data/state/<chain>.jsonl`, read only) and its artefact of the same window
(for validation); artefact `results/injection_<chain>[_arbiscan]_w<from>-<to>[_PILOT].json`,
counts and distributions only. `--no-baselines` skips the baselines and is always a pilot.
`--cases-out` writes every evaluation with addresses (placeholders P0, P1, ...) as JSON lines
outside the repository, for the independent re-derivation; its sha256 enters the artefact.
Failure modes (loud): rebuilt counts differ (validation); a placeholder below `n_nodes` or a real
id outside the graph, an S record with a real spender, a direct T record on an existing pair
(ValueError).
Complexity: one heuristic run (~0.2 s on the Arbitrum candidate set) per case and channel for
sufficiency; the local evaluator touches only the components of the target nodes.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import defence_baselines as db  # noqa: E402
import forged_record_fees as frf  # noqa: E402

sa, ep, dr = aa.sa, aa.ep, aa.dr
REPO = aa.REPO
CAP = sa.DEGREE_CAP
S, T = "S", "T"
CHANNELS = (S, T)
ATTACH, MERGE, REMOVE = "attach", "merge", "remove"
CHANGES = (ATTACH, MERGE, REMOVE)
STRATA = {"2": (2, 2), "3_to_10": (3, 10), "over_10": (11, None)}
SMALL_STRATA = ("2", "3_to_10")
SEED, CASES = 20261119, 1000
REMOVAL_MINIMALITY_MAX_K_MINUS_1 = 3
NOT_ACHIEVABLE_BOUND = 3
MAX_INJECTIONS = 200_000
SPOT_EVERY = 10
OWNER_CAUSED = aa.PAIR_CODE[aa.OWNER_CAUSED]
CHANNEL_CODE = {S: aa.PAIR_CODE[aa.FORGED], T: aa.PAIR_CODE[aa.UNRESOLVED]}
# which channels' records each filter of E11 admits (design section 8, entry of 2026-12-03)
BASELINE_ADMITS = {"strict": frozenset(), "no_zero_records": frozenset({T}),
                   "state_change": frozenset({T}), "state_consistent": frozenset({S, T})}
if tuple(BASELINE_ADMITS) != tuple(db.FILTERS):
    raise RuntimeError("BASELINE_ADMITS must name the filters of defence_baselines.py, in order")


# ================================================================================================
# The candidate pairs and their classes
# ================================================================================================
def load_pairs(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts: dict,
               labels: str = "dune", workers: int = ep.DEFAULT_WORKERS,
               limit_chunks: int | None = None, labels_dir: Path = dr.LABELS_DIR,
               states: dict | None = None) -> dict:
    """Candidate pairs as integer ids with their pair class codes, by the code of
    `approval_attribution.run` (same functions, same order of rules). With `states` (the state
    cache of `defence_baselines.py`), also the candidate-pair masks of its four filters, by its
    functions; a state point missing from the cache gets no answer, as in that script."""
    exch, _ = dr.load_exchange_addresses(chain, labels, labels_dir)
    win, jobs, scan = sa.scan_window(chain, chain_dir, results_dir, workers, limit_chunks)
    cand = sa.candidates(chain, scan["keys"], scan["masks"], status_fn, exch)
    masks, m = cand["masks"], len(cand["masks"])
    need_idx = np.flatnonzero((masks & ep.A) == 0)
    sa._init(*ep.load_token_sets(chain, results_dir))
    rows = aa.collect_rows(jobs, cand["keys"][need_idx])
    aa.classify_rows(rows, receipts)
    by_pair: dict[int, set] = {}
    for r in rows:
        by_pair.setdefault(r["pair"], set()).add(r["class"])
    codes = np.full(m, OWNER_CAUSED, dtype=np.uint8)
    for j, i in enumerate(need_idx.tolist()):
        codes[i] = (aa.PAIR_CODE[aa.UNRESOLVED] if j not in by_pair
                    else aa.PAIR_CODE[aa.pair_class(by_pair[j])])
    not_spender = (dr.rows_in(cand["nodes"], exch) if len(exch) and cand["n_nodes"]
                   else np.zeros(cand["n_nodes"], bool))
    out = {"window": win["window"], "o": np.asarray(cand["o_ids"], np.int64),
           "s": np.asarray(cand["s_ids"], np.int64), "n_nodes": int(cand["n_nodes"]),
           "codes": codes, "not_spender": np.asarray(not_spender, bool),
           "nodes": cand["nodes"]}
    if states is not None:
        values = db.collect_values(jobs, {(r["tx"], r["log_index"]) for r in rows})
        for r in rows:
            r["value"] = values.get((r["tx"], r["log_index"]), -1)   # -1 matches no allowance
        points = db.state_points(rows)
        db.judge_rows(rows, states)
        out["baselines"] = db.survivors(m, (masks & ep.A) != 0, need_idx, rows)
        out["baseline_inputs"] = {
            "records": len(rows),
            "records_without_a_value": sum(1 for r in rows if r["value"] == -1),
            "state_points": len(points),
            "state_points_missing_from_the_cache": sum(1 for p in points if p not in states)}
    return out


# ================================================================================================
# The base graph and a local evaluator of injections
# ================================================================================================
class Base:
    """The candidate pairs, their degrees and the heuristic's output, with an exact local
    evaluation of an injection that touches only the components of the nodes it names."""

    def __init__(self, o: np.ndarray, s: np.ndarray, n_nodes: int, cap: int = CAP,
                 not_spender: np.ndarray | None = None):
        self.o, self.s, self.n, self.cap = np.asarray(o, np.int64), np.asarray(s, np.int64), \
            int(n_nodes), cap
        # labelled exchanges among the accounts: the exchange filter drops a pair naming one as
        # spender, so an injected record cannot name it as spender either
        self.no_sp = (np.zeros(self.n, bool) if not_spender is None
                      else np.asarray(not_spender, bool))
        if len(self.no_sp) != self.n:
            raise ValueError("not_spender must have one entry per account")
        if len(self.s) and self.no_sp[self.s].any():
            raise ValueError("a candidate pair names a labelled exchange as spender")
        self.out = np.bincount(self.o, minlength=self.n)
        self.inn = np.bincount(self.s, minlength=self.n)
        self.h = sa.heuristic(self.o, self.s, self.n, cap)
        self.labels = self.h["labels"]
        self.keep = (self.out[self.o] <= cap) & (self.inn[self.s] <= cap)
        self.pid = np.sort(self.o * self.n + self.s)
        kept = np.flatnonzero(self.keep)
        self.kept_pid = set((self.o[kept] * self.n + self.s[kept]).tolist())
        lab = self.labels[self.o[kept]]
        order = np.argsort(lab, kind="stable")
        self._edges_by_label = {}
        if len(kept):
            ks, starts = np.unique(lab[order], return_index=True)
            ends = list(starts[1:]) + [len(order)]
            for k, a, b in zip(ks.tolist(), starts.tolist(), ends):
                idx = kept[order[a:b]]
                self._edges_by_label[k] = list(zip(self.o[idx].tolist(), self.s[idx].tolist()))
        self._kept_out = {}
        self._kept_in = {}
        for u, v in zip(self.o[kept].tolist(), self.s[kept].tolist()):
            self._kept_out.setdefault(u, []).append((u, v))
            self._kept_in.setdefault(v, []).append((u, v))
        sizes = self.h["sizes"]
        self.members: dict[int, list[int]] = {}
        for x in np.flatnonzero(self.labels >= 0).tolist():
            self.members.setdefault(int(self.labels[x]), []).append(x)
        self.sizes = {k: int(sizes[k]) for k in self.members}

    # --- degrees and existence ------------------------------------------------------------------
    def deg_out(self, x: int) -> int:
        return int(self.out[x]) if x < self.n else 0

    def deg_in(self, x: int) -> int:
        return int(self.inn[x]) if x < self.n else 0

    def may_be_spender(self, v: int) -> bool:
        return v >= self.n or not self.no_sp[v]

    def admitted(self, records: list[tuple[int, int]]) -> list[tuple[int, int]]:
        """The records the candidate filters let through (no labelled exchange as spender)."""
        return [(u, v) for u, v in records if self.may_be_spender(v)]

    def exists(self, u: int, v: int) -> bool:
        if u >= self.n or v >= self.n:
            return False
        p = u * self.n + v
        i = np.searchsorted(self.pid, p)
        return bool(i < len(self.pid) and self.pid[i] == p)

    # --- local evaluation -------------------------------------------------------------------------
    def local(self, records: list[tuple[int, int]]) -> dict:
        """Effect of adding `records` (node ids; placeholders >= n): new degrees, base kept pairs
        that leave the output, injected pairs that are kept."""
        new = list(dict.fromkeys((u, v) for u, v in self.admitted(records)
                                 if u != v and not self.exists(u, v)))
        dout, din = Counter(u for u, _ in new), Counter(v for _, v in new)
        cap = self.cap
        removed = set()
        for x, d in dout.items():
            if x < self.n and self.out[x] <= cap < self.out[x] + d:
                removed.update(self._kept_out.get(x, ()))
        for x, d in din.items():
            if x < self.n and self.inn[x] <= cap < self.inn[x] + d:
                removed.update(self._kept_in.get(x, ()))
        kept_new = [(u, v) for u, v in new
                    if self.deg_out(u) + dout[u] <= cap and self.deg_in(v) + din[v] <= cap]
        return {"new": new, "dout": dout, "din": din, "removed": removed, "kept_new": kept_new}

    def local_pair_kept(self, ev: dict, u: int, v: int) -> bool:
        return (u * self.n + v in self.kept_pid and (u, v) not in ev["removed"]) or \
            (u, v) in set(ev["kept_new"])

    def local_connected(self, ev: dict, x: int, y: int) -> bool:
        """Are x and y in one entity of the raw output after the injection?"""
        touched = {z for p in ev["removed"] for z in p} | {z for p in ev["kept_new"] for z in p}
        affected = {int(self.labels[z]) for z in touched if z < self.n and self.labels[z] >= 0}

        def lab(z):
            return int(self.labels[z]) if z < self.n else -1
        if x not in touched and lab(x) not in affected:
            return lab(x) >= 0 and lab(x) == lab(y) and y not in touched
        adj: dict[int, list[int]] = {}
        for k in affected:
            for u, v in self._edges_by_label.get(k, ()):
                if (u, v) not in ev["removed"]:
                    adj.setdefault(u, []).append(v)
                    adj.setdefault(v, []).append(u)
        for u, v in ev["kept_new"]:
            adj.setdefault(u, []).append(v)
            adj.setdefault(v, []).append(u)
        seen, stack = {x}, [x]
        while stack:
            z = stack.pop()
            if z == y:
                return True
            for w in adj.get(z, ()):
                if w not in seen:
                    seen.add(w)
                    stack.append(w)
        return False

    def local_collateral(self, ev: dict, target: tuple[int, int] | None) -> tuple[int, int]:
        """(base kept pairs other than the target that leave, addresses that leave the output)."""
        removed = ev["removed"] - ({target} if target else set())
        gone = 0
        ends = {z for p in ev["removed"] for z in p}
        new_ends = {z for p in ev["kept_new"] for z in p}
        for z in ends:
            if z in new_ends:
                continue
            still = any(p not in ev["removed"] for p in self._kept_out.get(z, ())) or \
                any(p not in ev["removed"] for p in self._kept_in.get(z, ()))
            gone += not still
        return len(removed), gone

    # --- full evaluation ----------------------------------------------------------------------
    def full(self, records: list[tuple[int, int]]) -> dict:
        """The heuristic run again on the candidate pairs plus the records."""
        check_ids(records, self.n)
        n2 = max([self.n] + [max(u, v) + 1 for u, v in records])
        records = self.admitted(records)
        o2 = np.concatenate([self.o, np.asarray([u for u, _ in records], np.int64)])
        s2 = np.concatenate([self.s, np.asarray([v for _, v in records], np.int64)])
        if records:
            pid2 = o2 * n2 + s2
            _, first = np.unique(pid2, return_index=True)
            keep_rows = np.zeros(len(pid2), bool)
            keep_rows[first] = True
            o2, s2 = o2[keep_rows], s2[keep_rows]
        h = sa.heuristic(o2, s2, n2, self.cap)
        kept = set((h["ko"] * np.int64(n2) + h["ks"]).tolist())
        return {"h": h, "n2": n2, "kept": kept}

    def full_connected(self, f: dict, x: int, y: int) -> bool:
        lab = f["h"]["labels"]
        return bool(lab[x] >= 0 and lab[x] == lab[y])

    def full_pair_kept(self, f: dict, u: int, v: int) -> bool:
        return u * f["n2"] + v in f["kept"]

    def full_collateral(self, f: dict, target: tuple[int, int] | None) -> tuple[int, int]:
        base = {(p // self.n, p % self.n) for p in self.kept_pid}
        after = {(p // f["n2"], p % f["n2"]) for p in f["kept"]}
        lost = base - after - ({target} if target else set())
        member0 = self.labels >= 0
        member1 = f["h"]["member"][:self.n]
        return len(lost), int((member0 & ~member1).sum())


def check_ids(records: list[tuple[int, int]], n_nodes: int, channel: str | None = None,
              placeholders_from: int | None = None) -> None:
    """Raise ValueError for a negative id, or, when `placeholders_from` is given, for a node id
    that is neither a real node (< n_nodes) nor a placeholder (>= placeholders_from >= n_nodes);
    for channel S, also for a spender that is a real node."""
    for u, v in records:
        if u < 0 or v < 0:
            raise ValueError(f"negative node id in {(u, v)}")
        if channel == S and v < n_nodes:
            raise ValueError(f"channel S names a placeholder as spender, not node {v}")
    if placeholders_from is not None and placeholders_from < n_nodes:
        raise ValueError("placeholders would collide with real nodes")


# ================================================================================================
# Formulas (the counts the formal core must state)
# ================================================================================================
def prescribe_join(base: Base, xs: list[int], ys: list[int], channel: str) -> tuple[int | None, list]:
    """Minimum records and the prescribed injection for "some node of xs ends in the entity of
    some node of ys". Placeholders are base.n, base.n + 1, ..."""
    cap, p = base.cap, base.n
    ro_x = [x for x in sorted(xs) if base.deg_out(x) <= cap - 1]
    ri_x = [x for x in sorted(xs) if base.deg_in(x) <= cap - 1 and base.may_be_spender(x)]
    ro_y = [y for y in sorted(ys) if base.deg_out(y) <= cap - 1]
    ri_y = [y for y in sorted(ys) if base.deg_in(y) <= cap - 1 and base.may_be_spender(y)]
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel {channel!r}")
    if channel == S:                    # at L = 1 the placeholder would have two pairs
        return (2, [(ro_x[0], p), (ro_y[0], p)]) if cap >= 2 and ro_x and ro_y else (None, [])
    direct = [(ro_x[0], ri_y[0])] if ro_x and ri_y else []
    direct += [(ro_y[0], ri_x[0])] if ri_x and ro_y else []
    if direct:
        u, v = direct[0]
        if base.exists(u, v):           # both ends have room, so an existing pair would be kept
            raise ValueError(f"direct record on an existing pair {(u, v)}")
        return 1, [(u, v)]
    if cap < 2:                         # formal note, Theorem 3: only a direct pair joins at L = 1
        return None, []
    if ro_x and ro_y:
        return 2, [(ro_x[0], p), (ro_y[0], p)]
    if ri_x and ri_y:
        return 2, [(p, ri_x[0]), (p, ri_y[0])]
    return None, []


def prescribe_remove(base: Base, o: int, s: int, channel: str) -> tuple[int, list]:
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel {channel!r}")
    cap, p = base.cap, base.n
    if channel == S or base.deg_out(o) >= base.deg_in(s):
        k = cap + 1 - base.deg_out(o)
        return k, [(o, p + j) for j in range(k)]
    k = cap + 1 - base.deg_in(s)
    return k, [(p + j, s) for j in range(k)]


# ================================================================================================
# Moves and the minimality check
# ================================================================================================
def moves(targets: list[int], n_place: int, n_nodes: int, channel: str) -> list[tuple[int, int]]:
    """Every record the channel allows among the target nodes and `n_place` placeholders."""
    places = list(range(n_nodes, n_nodes + n_place))
    nodes = sorted(set(targets)) + places
    if channel == S:
        return [(u, v) for u in nodes for v in places if u != v]
    return [(u, v) for u in nodes for v in nodes if u != v]


def injections(mv: list, max_size: int):
    for r in range(max_size + 1):
        yield from itertools.combinations(mv, r)


def count_injections(n_moves: int, max_size: int) -> int:
    return sum(math.comb(n_moves, r) for r in range(max_size + 1))


def minimality(base: Base, change: str, target, targets: list[int], channel: str,
               k: int | None, rng=None, spot: bool = False) -> dict:
    """Try every injection of fewer records than k (or up to NOT_ACHIEVABLE_BOUND when k is None)
    over the moves among the target nodes; report whether any produces the change."""
    if k is None:
        bound = NOT_ACHIEVABLE_BOUND
        while bound > 0 and count_injections(len(moves(targets, bound, base.n, channel)),
                                             bound) > MAX_INJECTIONS:
            bound -= 1
    else:
        bound = k - 1
    mv = base.admitted(moves(targets, max(bound, 0), base.n, channel))
    n_inj = count_injections(len(mv), bound)
    if n_inj > MAX_INJECTIONS:
        return {"checked": False, "bound": bound, "injections": n_inj}
    found, spot_ok = None, None
    for inj in injections(mv, bound):
        ev = base.local(list(inj))
        if achieved(base, ev, change, target, local=True):
            found = list(inj)
            break
    if spot and mv and rng is not None:
        size = int(rng.integers(0, bound + 1)) if bound > 0 else 0
        pick = [mv[i] for i in rng.choice(len(mv), size=min(size, len(mv)), replace=False)]
        spot_ok = achieved(base, base.local(pick), change, target, local=True) == \
            achieved(base, base.full(pick), change, target, local=False)
    return {"checked": True, "bound": bound, "injections": n_inj, "found_smaller": found is not None,
            "spot_full_agrees": spot_ok}


def achieved(base: Base, ev: dict, change: str, target, local: bool) -> bool:
    if change == REMOVE:
        u, v = target
        return not (base.local_pair_kept(ev, u, v) if local else base.full_pair_kept(ev, u, v))
    x, y = target
    return base.local_connected(ev, x, y) if local else base.full_connected(ev, x, y)


# ================================================================================================
# Sampling
# ================================================================================================
def stratum_of(size: int) -> str:
    for name, (lo, hi) in STRATA.items():
        if size >= lo and (hi is None or size <= hi):
            return name
    raise ValueError(f"no stratum for an entity of size {size}")


def sample_cases(base: Base, n_cases: int = CASES, seed: int = SEED) -> list[dict]:
    """The cases of each change and stratum, deterministic for a seed."""
    rng = np.random.default_rng(seed)
    by_stratum: dict[str, list[int]] = {k: [] for k in STRATA}
    for lab, size in sorted(base.sizes.items()):
        by_stratum[stratum_of(size)].append(lab)
    outside = np.flatnonzero(base.labels[:base.n] < 0)
    kept = np.flatnonzero(base.keep)
    cases = []
    for st, labs in by_stratum.items():
        if not labs:
            continue
        in_st = set(labs)
        pairs = [int(i) for i in kept if int(base.labels[base.o[i]]) in in_st]
        for i in sorted(rng.choice(pairs, size=min(n_cases, len(pairs)), replace=False).tolist()):
            cases.append({"change": REMOVE, "stratum": st, "pair": (int(base.o[i]), int(base.s[i]))})
        for _ in range(n_cases if len(outside) else 0):
            lab = labs[int(rng.integers(len(labs)))]
            mem = base.members[lab]
            cases.append({"change": ATTACH, "stratum": st,
                          "a": int(outside[int(rng.integers(len(outside)))]),
                          "b": int(mem[int(rng.integers(len(mem)))]), "entity": lab})
        if len(labs) >= 2:
            for _ in range(n_cases):
                i, j = rng.choice(len(labs), size=2, replace=False)
                cases.append({"change": MERGE, "stratum": st, "entities": (labs[int(i)], labs[int(j)])})
    return cases


def case_sets(base: Base, case: dict) -> tuple[list[int], list[int], tuple, list[int]]:
    """(xs, ys, target, target nodes) of a case."""
    if case["change"] == ATTACH:
        ys = base.members[case["entity"]]
        return [case["a"]], ys, (case["a"], case["b"]), [case["a"]] + ys
    if case["change"] == MERGE:
        e1, e2 = case["entities"]
        xs, ys = base.members[e1], base.members[e2]
        return xs, ys, (xs[0], ys[0]), xs + ys
    o, s = case["pair"]
    return [o], [s], (o, s), [o, s]


# ================================================================================================
# Run
# ================================================================================================
def evaluate_arm(arm: Base, records: list[tuple[int, int]], change: str, target,
                 spot: bool) -> dict:
    """What the records an arm admits do to its output: whether its kept pairs change, whether
    the change of the case already holds in the arm without them, and whether it appears (does
    not hold before, holds after). The change is read on the target nodes of the raw case
    (`case_sets`), not on the arm's own entities. On a spot case the arm's heuristic output and
    the full heuristic on the arm plus the records are compared with the local answers."""
    before = achieved(arm, arm.local([]), change, target, local=True)
    ev = arm.local(records)
    after = achieved(arm, ev, change, target, local=True)
    out = {"admitted": len(records), "output_changed": bool(ev["removed"] or ev["kept_new"]),
           "holds_before": bool(before), "change_appears": bool(after and not before)}
    if spot:
        f0 = {"h": arm.h, "n2": arm.n,
              "kept": set((arm.h["ko"] * np.int64(arm.n) + arm.h["ks"]).tolist())}
        before_full = achieved(arm, f0, change, target, local=False)
        f = arm.full(records) if records else f0
        kept_before = {(p // arm.n, p % arm.n) for p in f0["kept"]}
        kept_after = {(p // f["n2"], p % f["n2"]) for p in f["kept"]}
        out["spot_full_agrees"] = bool(
            before_full == before
            and (kept_after != kept_before) == out["output_changed"]
            and (achieved(arm, f, change, target, local=False) and not before_full)
            == out["change_appears"])
    return out


def evaluate_case(base: Base, codes: np.ndarray, oc: dict, case: dict, channel: str,
                  rng, spot: bool, arms: dict | None = None) -> dict:
    """Sufficiency, minimality and collateral of one case on one channel; with `arms`, also the
    effect of the prescribed injection on each baseline of E11."""
    xs, ys, target, tnodes = case_sets(base, case)
    if case["change"] == REMOVE:
        k, inj = prescribe_remove(base, target[0], target[1], channel)
    else:
        k, inj = prescribe_join(base, xs, ys, channel)
    check_ids(inj, base.n, channel, base.n)
    out = {"change": case["change"], "stratum": case["stratum"], "channel": channel, "k": k,
           "target": target, "injection": inj}
    rem_target = target if case["change"] == REMOVE else None
    if k is not None:
        ev, f = base.local(inj), base.full(inj)
        suff_local = achieved(base, ev, case["change"], target, local=True)
        suff_full = achieved(base, f, case["change"], target, local=False)
        col_local, col_full = base.local_collateral(ev, rem_target), base.full_collateral(f, rem_target)
        out |= {"sufficient": bool(suff_full), "local_agrees": suff_local == suff_full
                and col_local == col_full, "collateral_pairs": col_full[0],
                "collateral_addresses": col_full[1]}
        # the owner_caused arm built from the candidate pairs plus the injected ones, by its rule
        o_all = np.concatenate([base.o, np.asarray([u for u, _ in inj], np.int64)])
        s_all = np.concatenate([base.s, np.asarray([v for _, v in inj], np.int64)])
        c_all = np.concatenate([codes, np.full(len(inj), CHANNEL_CODE[channel], np.uint8)])
        sel = c_all == OWNER_CAUSED
        out["owner_caused_admitted"] = int(sel[len(codes):].sum())
        if spot:
            n2 = max([base.n] + [max(u, v) + 1 for u, v in inj])
            h2 = sa.heuristic(o_all[sel], s_all[sel], n2)
            out["owner_caused_unchanged"] = bool(
                np.array_equal(h2["ko"], oc["ko"]) and np.array_equal(h2["ks"], oc["ks"])
                and np.array_equal(h2["labels"][:base.n], oc["labels"])
                and not (h2["labels"][base.n:] >= 0).any())
        if arms:
            out["baselines"] = {
                f: evaluate_arm(arm, inj if channel in BASELINE_ADMITS[f] else [],
                                case["change"], target, spot)
                for f, arm in arms.items()}
    small = case["stratum"] in SMALL_STRATA
    want_min = (small and case["change"] != REMOVE) or \
        (case["change"] == REMOVE and k is not None and k - 1 <= REMOVAL_MINIMALITY_MAX_K_MINUS_1) or \
        (k is None and small)
    out["minimality"] = (minimality(base, case["change"], target, tnodes, channel, k, rng, spot)
                         if want_min else {"checked": False, "reason": "outside the checked set"})
    return out


def aggregate(results: list[dict]) -> dict:
    out = {}
    for r in results:
        g = out.setdefault(r["change"], {}).setdefault(r["stratum"], {}).setdefault(r["channel"], {
            "cases": 0, "k": Counter(), "not_achievable": 0, "sufficient": 0, "insufficient": 0,
            "local_disagrees": 0, "minimality_checked": 0, "minimality_failed": 0,
            "minimality_bound": Counter(), "spot_checks": 0, "spot_disagrees": 0,
            "collateral_pairs": [], "collateral_addresses": [], "owner_caused_admitted": 0,
            "owner_caused_spot_checks": 0, "owner_caused_changed": 0})
        g["cases"] += 1
        g["k"][str(r["k"])] += 1
        for f, b in r.get("baselines", {}).items():
            gb = g.setdefault("baselines", {}).setdefault(f, {
                "cases_with_an_injection": 0, "admitted_any": 0, "records_admitted": 0,
                "output_changed": 0, "holds_before": 0, "change_appears": 0, "spot_checks": 0,
                "spot_disagrees": 0})
            gb["cases_with_an_injection"] += 1
            gb["admitted_any"] += b["admitted"] > 0
            gb["records_admitted"] += b["admitted"]
            gb["output_changed"] += b["output_changed"]
            gb["holds_before"] += b["holds_before"]
            gb["change_appears"] += b["change_appears"]
            if "spot_full_agrees" in b:
                gb["spot_checks"] += 1
                gb["spot_disagrees"] += not b["spot_full_agrees"]
        if r["k"] is None:
            g["not_achievable"] += 1
        else:
            g["sufficient" if r["sufficient"] else "insufficient"] += 1
            g["local_disagrees"] += not r["local_agrees"]
            g["collateral_pairs"].append(r["collateral_pairs"])
            g["collateral_addresses"].append(r["collateral_addresses"])
            g["owner_caused_admitted"] += r["owner_caused_admitted"]
            if "owner_caused_unchanged" in r:
                g["owner_caused_spot_checks"] += 1
                g["owner_caused_changed"] += not r["owner_caused_unchanged"]
        m = r["minimality"]
        if m["checked"]:
            g["minimality_checked"] += 1
            g["minimality_failed"] += m["found_smaller"]
            g["minimality_bound"][str(m["bound"])] += 1
            if m["spot_full_agrees"] is not None:
                g["spot_checks"] += 1
                g["spot_disagrees"] += not m["spot_full_agrees"]
    for ch in out.values():
        for st in ch.values():
            for g in st.values():
                g["k"], g["minimality_bound"] = dict(g["k"]), dict(g["minimality_bound"])
                for key in ("collateral_pairs", "collateral_addresses"):
                    values = g.pop(key)
                    g[key] = frf.describe(values) | {"cases_with_any": sum(1 for v in values if v)}
    return out


def case_record(i: int, r: dict, nodes, n_nodes: int) -> dict:
    """One evaluation with real addresses and placeholders named P0, P1, ..., for the
    independent re-derivation (written outside the repository; design sections 2 and 5)."""
    def name(x):
        if x >= n_nodes:
            return f"P{x - n_nodes}"
        v = nodes[x]                    # a 20-byte uint8 row in the data, a string in tests
        return "0x" + bytes(v).hex() if isinstance(v, np.ndarray) else str(v)
    keep = ("change", "stratum", "channel", "k", "sufficient", "collateral_pairs",
            "collateral_addresses", "owner_caused_admitted", "minimality", "baselines")
    return {"case": i, "target": [name(x) for x in r["target"]],
            "injection": [[name(u), name(v)] for u, v in r["injection"]],
            **{k: r[k] for k in keep if k in r}}


def run(pairs: dict, n_cases: int = CASES, seed: int = SEED, spot_every: int = SPOT_EVERY,
        log=print, case_sink=None) -> dict:
    """`case_sink`, if given, receives `case_record` of every evaluation (needs pairs["nodes"])."""
    t0 = time.time()
    base = Base(pairs["o"], pairs["s"], pairs["n_nodes"], not_spender=pairs.get("not_spender"))
    codes = pairs["codes"]
    sel = codes == OWNER_CAUSED
    oc = sa.heuristic(base.o[sel], base.s[sel], base.n)
    arms = {}
    if pairs.get("baselines") is not None:
        for f in BASELINE_ADMITS:
            keep = np.asarray(pairs["baselines"][f], bool)
            if len(keep) != len(base.o):
                raise ValueError(f"the mask of {f} must have one entry per candidate pair")
            arms[f] = Base(base.o[keep], base.s[keep], base.n, not_spender=pairs.get("not_spender"))
    cases = sample_cases(base, n_cases, seed)
    rng = np.random.default_rng(seed + 1)
    results = []
    for i, case in enumerate(cases):
        for ch in CHANNELS:
            results.append(evaluate_case(base, codes, oc, case, ch, rng, i % spot_every == 0,
                                         arms))
            if case_sink is not None:
                case_sink(case_record(i, results[-1], pairs["nodes"], base.n))
        if i % 500 == 0:
            log(f"case {i:,} of {len(cases):,}, {time.time() - t0:.0f}s")
    agg = aggregate(results)
    flat = [g for ch in agg.values() for st in ch.values() for g in st.values()]
    g4_fail = sum(g["insufficient"] + g["minimality_failed"] + g["local_disagrees"]
                  + g["spot_disagrees"] for g in flat)
    c4_fail = sum(g["owner_caused_admitted"] + g["owner_caused_changed"] for g in flat)
    return {
        "design": "docs/EXPERIMENT_INJECTION.md, sections 3 and 8",
        "window": {"blocks": pairs["window"]}, "degree_limit": CAP, "seed": seed,
        "cases_per_change_and_stratum": n_cases, "spot_every": spot_every,
        "base": {"candidate_pairs": int(len(base.o)), "candidate_addresses": base.n,
                 "pair_classes": {c: int((codes == aa.PAIR_CODE[c]).sum()) for c in aa.PAIR_CLASSES},
                 "raw": base.h["summary"],
                 "accounts_that_are_labelled_exchanges": int(base.no_sp.sum()),
                 "entities_by_stratum": dict(Counter(stratum_of(s) for s in base.sizes.values()))},
        "cases": len(cases), "by_change": agg,
        "g4": {"failures": g4_fail, "reading": "passes" if g4_fail == 0 else "fails",
               "cases_with_a_minimality_check": sum(g["minimality_checked"] for g in flat),
               "case_channel_evaluations": len(results)},
        "c4": {"failures": c4_fail, "reading": "holds on the sample" if c4_fail == 0 else "fails",
               "note": "the owner_caused arm admits only pairs of class owner_caused, so it is "
                       "unchanged by construction; the check confirms the code path"},
        "baselines_of_e11": baselines_block(pairs, codes, arms, flat),
        "seconds": round(time.time() - t0, 1),
    }


def baselines_block(pairs: dict, codes: np.ndarray, arms: dict, flat: list[dict]) -> dict:
    """The rebuilt baseline arms and the totals of their spot checks (no reading)."""
    if not arms:
        return {"evaluated": False}
    return {
        "evaluated": True,
        "design": "docs/EXPERIMENT_INJECTION.md, section 8, entry of 2026-12-03",
        "admits": {f: sorted(ch) for f, ch in BASELINE_ADMITS.items()},
        "inputs": pairs.get("baseline_inputs"),
        "arms": {f: {"candidate_pairs_kept_by_class": db.classes_of(
                        np.asarray(pairs["baselines"][f], bool), codes),
                     "raw": arm.h["summary"]} for f, arm in arms.items()},
        "spot_checks": sum(gb["spot_checks"] for g in flat for gb in g.get("baselines", {}).values()),
        "spot_disagrees": sum(gb["spot_disagrees"] for g in flat
                              for gb in g.get("baselines", {}).values()),
        "note": "descriptions without a reading; each arm receives the records of the injection "
                "prescribed for the raw arm that its rule admits",
    }


def validate(result: dict, attribution: dict | None, of_record: bool,
             e11: dict | None = None) -> dict:
    b = result["base"]
    checks = {"every_case_evaluated_on_both_channels":
              result["g4"]["case_channel_evaluations"] == 2 * result["cases"]}
    bl = result["baselines_of_e11"]
    if bl["evaluated"]:
        checks["baselines_local_agrees_with_full"] = bl["spot_disagrees"] == 0
        checks["baselines_spot_checked"] = bl["spot_checks"] > 0 or result["cases"] == 0
        if bl["inputs"] is None:                  # synthetic masks: allowed in a pilot only
            checks["baselines_rebuilt_from_the_caches"] = not of_record
        else:
            checks["baselines_every_state_point_cached"] = (
                bl["inputs"]["state_points_missing_from_the_cache"] == 0)
            checks["baselines_every_record_has_a_value"] = (
                bl["inputs"]["records_without_a_value"] == 0)
        if e11 is None:
            checks["baselines_same_as_e11"] = not of_record
        else:
            checks["baselines_same_as_e11"] = bool(
                e11["window"]["blocks"] == result["window"]["blocks"]
                and all(e11["filters"][f]["candidate_pairs_kept_by_class"]
                        == bl["arms"][f]["candidate_pairs_kept_by_class"]
                        and e11["arms"][f] == bl["arms"][f]["raw"] for f in BASELINE_ADMITS))
    else:
        checks["baselines_evaluated"] = not of_record
    if attribution is None:
        checks["same_pairs_as_the_attribution"] = not of_record
    else:
        checks["same_pairs_as_the_attribution"] = bool(
            attribution["window"]["blocks"] == result["window"]["blocks"]
            and attribution["pairs"] == b["pair_classes"]
            and attribution["arms"]["raw"] == b["raw"])
    return {"ok": all(checks.values()), "checks": checks}


def artefact_name(chain: str, labels: str, window: list, pilot: bool, ok: bool) -> str:
    return aa.artefact_name(chain, labels, window, pilot, ok, stem="injection")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--receipt-cache-dir", default=str(HERE.parent / "data" / "receipts"))
    ap.add_argument("--state-cache-dir", default=str(HERE.parent / "data" / "state"),
                    help="allowance cache of defence_baselines.py (read only)")
    ap.add_argument("--no-baselines", action="store_true", help="always a pilot")
    ap.add_argument("--cases-out", default=None,
                    help="JSON-lines file of every evaluation with addresses, for the "
                         "re-derivation; must lie outside the repository")
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None, help="always a pilot")
    ap.add_argument("--cases", type=int, default=CASES)
    ap.add_argument("--of-record", action="store_true")
    ap.add_argument("--formal-check", default=None,
                    help="report of the independent check of the formulas (needed for a run of record)")
    a = ap.parse_args(argv)
    if a.of_record and (a.limit_chunks or not a.formal_check or not Path(a.formal_check).is_file()
                        or a.cases != CASES or a.no_baselines):
        ap.error("--of-record needs the full window, the design's sample size, an existing "
                 "--formal-check report and the baselines (no --no-baselines)")
    if a.cases_out and Path(a.cases_out).resolve().is_relative_to(REPO.resolve()):
        ap.error("--cases-out must lie outside the repository (design section 2)")
    chain_dir = Path(a.approvals_dir) / a.chain

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    receipts = aa.load_cache(Path(a.receipt_cache_dir) / f"{a.chain}.jsonl")
    state_path = Path(a.state_cache_dir) / f"{a.chain}.jsonl"
    if not a.no_baselines and not state_path.is_file():
        raise FileNotFoundError(f"no state cache at {state_path} (use --no-baselines for a pilot)")
    states = None if a.no_baselines else db.load_state_cache(state_path)
    pairs = load_pairs(a.chain, chain_dir, Path(a.results_dir), status_fn, receipts, a.labels,
                       a.workers, a.limit_chunks, states=states)
    del states
    sink, fh = None, None
    if a.cases_out:
        path = Path(a.cases_out).resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = path.open("w", encoding="utf-8")

        def sink(rec):
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    try:
        result = run(pairs, a.cases, case_sink=sink)
    finally:
        if fh is not None:
            fh.close()
    if a.cases_out:
        result["cases_file_sha256"] = hashlib.sha256(Path(a.cases_out).read_bytes()).hexdigest()
    result["chain"] = a.chain
    result["run_status"] = "of record" if a.of_record else "pilot"
    out_dir = Path(a.out_dir)
    att = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], False, True)
    attribution = json.loads(att.read_text()) if att.exists() else None
    e11_path = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"], False, True,
                                          stem="defence_baselines")
    e11 = json.loads(e11_path.read_text()) if e11_path.exists() else None
    result["validation"] = validate(result, attribution, a.of_record, e11)
    man = frf.manifest(chain_dir)
    for s_ in ("injection.py", "forged_record_fees.py", "defence_baselines.py"):
        man["scripts_sha256"][s_] = hashlib.sha256((HERE / s_).read_bytes()).hexdigest()
    man["e11_artefact_sha256"] = (hashlib.sha256(e11_path.read_bytes()).hexdigest()
                                  if e11 is not None else None)
    man["state_cache_sha256"] = (hashlib.sha256(state_path.read_bytes()).hexdigest()
                                 if not a.no_baselines else None)
    man["formal_check_sha256"] = (hashlib.sha256(Path(a.formal_check).read_bytes()).hexdigest()
                                  if a.formal_check else None)
    result["manifest"] = man
    out = out_dir / artefact_name(a.chain, a.labels, result["window"]["blocks"], not a.of_record,
                                  result["validation"]["ok"])
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{a.chain} [{result['run_status']}] validation "
          f"{'ok' if result['validation']['ok'] else 'FAILED'}; G4 {result['g4']['reading']}, "
          f"C4 {result['c4']['reading']} -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
