#!/usr/bin/env python3
"""Recount of the result files of the self-authorization experiments from the released pair lists.

Purpose
-------
`scripts/export_pairs.py` releases, per chain, one row per candidate pair of the
self-authorization heuristic (pseudonymised addresses, pair classes and flags). This script
recomputes from those lists alone every count of the result files that the lists determine, and
compares each with the result file by an explicit JSON path. It imports nothing from `scripts/`
and needs only the Python standard library: the heuristic, the comparison of two outputs and the
readings are written here from the rule text in the headers of `scripts/self_authorization.py`,
`scripts/approval_attribution.py`, `scripts/limit_sensitivity.py`, `scripts/undecided_pairs.py`,
`scripts/evidence_kinds.py`, `scripts/defence_baselines.py`, `scripts/special_accounts.py` and
`scripts/forged_senders.py`, restated below.

The rules restated
------------------
Heuristic at limit L, on a set of candidate pairs (owner, spender): keep a pair if its owner names
at most L spenders and its spender is named by at most L owners, both counted once on that set;
entities are the connected components of the kept pairs. Summary: pairs, owners and spenders over
the limit, pairs dropped and kept, clustered addresses, entities, entities of two, of three to
ten and over ten, the largest entity.
Comparison of arm a with arm b: pairs only in a, only in b, in both, and the share that differs
(symmetric difference over union); the same for clustered addresses; entities of a that are also
entities of b as sets (identical), and the share (ea + eb - 2 identical) / (ea + eb - identical);
addresses clustered in both whose a-entity meets several b-entities or whose b-entity meets
several a-entities, their share among the common addresses, and the numbers of a-entities and of
b-entities that meet several of the other. A share with an empty denominator is null.
Reading: "moves" if any of the three shares (pairs, addresses, entities) is at least 0.01,
"barely" if all three are below 0.001, "small" otherwise, "undefined (empty denominator)" if one
is null. Verdict: "moves" if the lower bound moves; "not attributed (upper bound moves, lower bound
does not)" if only the upper bound moves; otherwise the upper bound's reading.
Arms: raw (all pairs), no_forged (without forged pairs), owner_caused (owner-caused pairs only);
lower bound raw against no_forged, upper bound raw against owner_caused. The arms of
self_authorization.py select pairs by the class bits of their records (A 1, Z 2, C 4, D 8, O 16,
OZ 32): raw any, moderate A or O, strict A, no_zero without Z and OZ, no_counterfeit without C and
D, no_exact_counterfeit without C (a pair is in an arm if one of its bits is selected).
E8 loss: no_forged against owner_caused under the old, primary, r1_only and listed classes; F1
"holds" if no forged pair has an R3 record, "contradicted for N pairs" otherwise. E11: a filter's
arm is the pairs it admits; it is compared with owner_caused, no_forged and raw, and "matches the
rule", "comes close to the rule" or "differs from the rule" as its comparison with owner_caused
reads barely, small or moves. W1: the restricted output (owner-caused under E8 primary) against
the same without the pairs resting only on allowance_spent. Addresses below 0x10000: kept pairs
with such an end, the entities that hold one and their addresses, at each limit and arm. Forged
senders: a sender's class is poisoning if one of its pairs is, else related if one is, else other.
Two-sided arm (E15): the pairs with ts_draws 1; its output at the limit of ten (whose kept pairs
must be exactly the rows with ts_kept 1), compared with no_forged and, where the list has the E8
and W1 columns, with E_minus (owner-caused under E8 primary, without the pairs resting only on
allowance_spent); for each reference arm, its kept pairs and those among them with ts_draws 1
(share 0.0 when it keeps none); pairs and kept pairs of the arm by class.

Companion lists: `pairs_<chain>_added.csv.gz` (written by `scripts/add_pair_columns.py`) holds
columns added after the release, row by row in the order of `pairs_<chain>.csv.gz` with the same
owner and spender; its sidecar names the main list and its SHA-256 (`adds_to`). Its columns are
joined to the main list's after both are checked, and its artefacts of record are recounted with
the others.

Inputs: `--pairs-dir` with `pairs_<chain>.json` and the `.csv.gz` it names (and the companion list
when present); `--results-dir` with the result files that the metadata lists. Output: `--out`, a JSON report with, per chain and
result file, each comparison (path, expected, recomputed, equal), the integrity checks (SHA-256
of the list and of each result file against the metadata) and the fields not recomputed, grouped
by reason. Counts only; no pseudonym is written.
Exit status: 0 if every comparison and integrity check agrees, 1 otherwise, 2 if no list is found.
Failure modes: a malformed list (ValueError: header, pseudonym form, duplicate pair, a class or
flag outside its values, a count that differs from the metadata).
Complexity: O(pairs) per clustering, one clustering per arm and limit (memoised); memory
O(pairs) in Python objects (about 1.4 million pairs on the largest chain).
Limitations: record-level fields (records, receipts, permits, transaction senders, tokens,
blocks), corpus provenance and addresses are not in the lists, so they are listed as not
recomputed. A result file whose column the list lacks is not recounted.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path

LIMIT_OF_RECORD = 10
LIMITS = (5, 10, 20, 50)
MOVES_SHARE, BARELY_SHARE = 0.01, 0.001
OC, INC, FG, UN = "owner_caused", "incomplete", "forged", "unresolved"
CLASSES = (OC, INC, FG, UN)
UNDEFINED = "undefined (empty denominator)"
NOT_ATTRIBUTED = "not attributed (upper bound moves, lower bound does not)"
NOT_DEPENDENT, DEPENDENT = "does not depend on the limit", "depends on the limit"
AGAINST_THE_RULE = {"barely": "matches the rule", "small": "comes close to the rule",
                    "moves": "differs from the rule"}
L1_TEXT = {"barely": "loses at most a negligible part", "small": "loses at most a small part",
           "moves": "loses a material part"}
HOLDS = "holds"
NONE_FOUND = "no output of record contains such an address"
A, Z, C, D, O, OZ = 1, 2, 4, 8, 16, 32
ALL_BITS = A | Z | C | D | O | OZ
SA_ARMS = {"raw": ALL_BITS, "moderate": A | O, "strict": A,
           "no_zero": ALL_BITS & ~(Z | OZ), "no_counterfeit": ALL_BITS & ~(C | D),
           "no_exact_counterfeit": ALL_BITS & ~C}
SA_COMPARISONS = {"raw_vs_moderate": ("raw", "moderate"), "moderate_vs_strict": ("moderate", "strict"),
                  "raw_vs_strict": ("raw", "strict"), "raw_vs_no_zero": ("raw", "no_zero"),
                  "raw_vs_no_counterfeit": ("raw", "no_counterfeit"),
                  "raw_vs_no_exact_counterfeit": ("raw", "no_exact_counterfeit")}
SA_UPPER, SA_LOWER = "raw_vs_moderate", "raw_vs_no_exact_counterfeit"
AA_COMPARISONS = {"raw_vs_no_forged": ("raw", "no_forged"), "raw_vs_owner_caused": ("raw", "owner_caused")}
AA_LOWER, AA_UPPER = "raw_vs_no_forged", "raw_vs_owner_caused"
E11_FILTERS = ("strict", "no_zero_records", "state_change", "state_consistent")
E11_REFERENCES = ("owner_caused", "no_forged", "raw")
E8_VARIANTS = ("old", "primary", "r1_only", "listed")
SPECIAL_COMPARISONS = {"raw_vs_no_forged": ("raw", "no_forged"),
                       "raw_vs_owner_caused": ("raw", "owner_caused"),
                       "no_forged_vs_owner_caused": ("no_forged", "owner_caused"),
                       "no_forged_e8_vs_owner_caused_e8": ("no_forged_e8", "owner_caused_e8")}
SHARES = ("pairs_differing_share", "addresses_differing_share", "entities_differing_share")
FS_CLASSES = ("poisoning", "related", "other")
PSEUDONYM_RE = re.compile(r"a_[0-9a-f]{20}")
FLAG_VALUES = {"0", "1"}
NEEDS = {"approval_attribution": ("class",), "limit_sensitivity": ("class",),
         "self_authorization": ("record_forms",),
         "undecided_pairs": ("class", "e8_primary", "e8_r1_only", "e8_listed", "e8_r1", "e8_r3"),
         "evidence_kinds": ("class", "e8_primary", "w1_allowance_spent_only"),
         "defence_baselines": ("class", "registry_positive", "e11_no_zero_records",
                               "e11_state_change", "e11_state_consistent"),
         "special_accounts": ("class", "e8_primary", "owner_below_0x10000", "spender_below_0x10000"),
         "forged_senders": ("class", "fs_class", "fs_related"),
         "two_sided": ("class", "ts_draws", "ts_kept")}
ADDED_FLAGS = ("ts_draws", "ts_kept")

# Fields of the result files that the lists do not determine, by path prefix ("*" matches any
# key); the longest matching prefix gives the reason.
TEXT = "text of the rules or readings fixed in advance, not a count"
PROV = "provenance of the run (window, labels, timing, manifest, validation), not determined by the pairs"
PRE = "counts before the candidate set (logs, account kinds, exchanges); the lists hold candidate pairs only"
REC = ("record-level counts (Approval records, receipts, transaction bodies, state answers); the "
       "lists hold one row per pair")
SENDERS = "needs the transaction sender of each record, which is not released"
TOKENS = "needs token addresses, which are not released"
BLOCKS = "needs block numbers, which are not released"
PERMITS = "needs the permit candidates of each record, which are not released"
LISTED = "needs the token list itself (its size and provenance); the list holds only its effect on classes"
EVKINDS = "needs the evidence kinds of every record of a pair; the list holds only the W1 flag"
ADDR = "real addresses, withheld"
NODEIDS = "keyed by the run's internal node number, which follows the order of the real addresses"
CORPUS = "needs the Transfer corpus (recipients, payments, blocks) or the records of each pair"
PULLED = "counts of the pulled transactions and their second-source sample, which are not released"
NOT_CANDIDATES = "needs the drawing pairs that are not candidate pairs, which are not released"
REASONS = [
    (("chain",), PROV), (("question",), TEXT), (("readings",), TEXT), (("readings_fixed",), TEXT),
    (("reading_fixed",), TEXT), (("method",), TEXT), (("deviations",), TEXT), (("design",), PROV),
    (("labels",), PROV), (("window",), PROV), (("manifest",), PROV), (("validation",), PROV),
    (("run_status",), PROV), (("seconds",), PROV), (("spot_check",), PROV),
    (("scan",), PRE), (("accounts",), PRE), (("funnel",), PRE), (("forms",), PRE),
    (("records",), REC), (("receipts",), REC), (("transactions",), REC), (("state_calls",), REC),
    (("states",), REC), (("traces",), REC), (("record_verdicts",), REC),
    (("record_verdicts_by_class",), REC), (("sample_of_positive_registry_records",), REC),
    (("candidates", "without_and_no_record_found"), REC),
    (("forged_pairs", "records"), REC), (("forged_pairs", "distinct_transaction_senders"), SENDERS),
    (("forged_pairs", "records_sent_by_the_named_spender"), SENDERS),
    (("forged_pairs", "pairs_of_the_most_active_sender"), SENDERS),
    (("forged_pairs", "tokens_by_records"), TOKENS), (("forged_pairs", "block_span"), BLOCKS),
    (("unresolved_pairs", "of_those"), REC), (("F1", "records_asked"), REC),
    (("resolution",), PERMITS), (("readings", "S_label"), LISTED),
    (("sensitivity_r2", "listed_tokens"), LISTED), (("sensitivity_r2", "list"), LISTED),
    (("undecided_in_the_raw_output_after_r1_r3",), REC),
    (("W1",), REC), (("W1", "pairs_with_an_allowance_spent_record"), EVKINDS), (("W2",), PERMITS),
    (("special_addresses_classed_active",), ADDR), (("of_which_among_the_candidate_accounts",), ADDR),
    (("node_ids",), ADDR), (("arms", "*", "degrees"), NODEIDS),
    (("classes",), TEXT), (("k",), TEXT), (("transfers",), CORPUS), (("forged", "records"), REC),
    (("forged", "records_sent_by_the_named_spender"), SENDERS), (("description",), CORPUS),
    (("data",), PULLED), (("second_source",), PULLED), (("set_n",), NOT_CANDIDATES),
]
DEFAULT_REASON = "not determined by the pair lists"


# ================================================================================================
# The pair lists
# ================================================================================================
class PairList:
    """One chain's list: owner and spender as integer ids (pseudonyms in sorted order) and the
    other columns as lists of strings."""

    def __init__(self, header: list[str], rows: list[list[str]]):
        if header[:2] != ["owner", "spender"] or "class" not in header:
            raise ValueError("the list must start with owner, spender and hold a class column")
        if len(set(header)) != len(header):
            raise ValueError("repeated column names")
        names = sorted({r[0] for r in rows} | {r[1] for r in rows})
        for p in names:
            if not PSEUDONYM_RE.fullmatch(p):
                raise ValueError("a pseudonym is not of the form a_ + 20 lower-case hex characters")
        idx = {p: i for i, p in enumerate(names)}
        self.index = idx
        self.n_nodes = len(names)
        self.o = [idx[r[0]] for r in rows]
        self.s = [idx[r[1]] for r in rows]
        self.n = len(rows)
        if len(set(zip(self.o, self.s))) != self.n:
            raise ValueError("a pair appears twice")
        if any(a == b for a, b in zip(self.o, self.s)):
            raise ValueError("a pair with owner = spender")
        self.cols = {}
        self.add_columns({h: [r[k] for r in rows] for k, h in enumerate(header) if k >= 2})
        self.memo: dict = {}

    def add_columns(self, cols: dict) -> None:
        """Add columns (lists of strings in row order) after checking their values."""
        for name, vals in cols.items():
            if name in self.cols:
                raise ValueError(f"column {name} is given twice")
            if len(vals) != self.n:
                raise ValueError(f"column {name} has the wrong length")
            if name in ("class", "e8_primary", "e8_r1_only", "e8_listed") and set(vals) - set(CLASSES):
                raise ValueError(f"column {name} holds a value that is not a pair class")
            if name == "fs_class" and set(vals) - set(FS_CLASSES) - {""}:
                raise ValueError("column fs_class holds a value that is not a sender class")
            if name == "fs_related" and set(vals) - FLAG_VALUES - {""}:
                raise ValueError("column fs_related holds a value that is not 0, 1 or empty")
            if (name.startswith(("e8_r", "e11_", "w1_")) and name not in ("e8_r1_only",)
                    or name.endswith("0x10000") or name == "registry_positive"):
                if set(vals) - FLAG_VALUES:
                    raise ValueError(f"column {name} holds a value that is not 0 or 1")
            if name == "record_forms" and any(not v.isdigit() or int(v) > ALL_BITS for v in vals):
                raise ValueError("column record_forms holds a value that is not a class mask")
            if name in ADDED_FLAGS and set(vals) - FLAG_VALUES:
                raise ValueError(f"column {name} holds a value that is not 0 or 1")
            self.cols[name] = vals

    def has(self, *names) -> bool:
        return all(n in self.cols for n in names)

    def where(self, name: str, value: str) -> list[int]:
        col = self.cols[name]
        return [i for i in range(self.n) if col[i] == value]

    def flag(self, name: str) -> list[bool]:
        return [v == "1" for v in self.cols[name]]


def read_list(meta: dict, pairs_dir: Path) -> tuple[PairList, list[dict]]:
    """The list named by the metadata, and the integrity checks of its file."""
    path = Path(pairs_dir) / meta["file"]
    data = path.read_bytes()
    checks = [check("sha256 of " + meta["file"], meta["sha256"], hashlib.sha256(data).hexdigest())]
    reader = csv.reader(io.StringIO(gzip.decompress(data).decode("ascii"), newline=""))
    header = next(reader)
    rows = [r for r in reader]
    if any(len(r) != len(header) for r in rows):
        raise ValueError("a row of the list has the wrong number of fields")
    pl = PairList(header, rows)
    checks.append(check("rows", meta["rows"], pl.n))
    checks.append(check("n_nodes (distinct pseudonyms)", meta["n_nodes"], pl.n_nodes))
    checks.append(check("columns", [c["name"] for c in meta["columns"]], header))
    return pl, checks


def read_added(meta_path: Path, main_meta: dict, pl: PairList, pairs_dir: Path) -> tuple[dict, list[dict]]:
    """Join the columns of a companion list to `pl`; its sidecar and the integrity checks of its
    file. Raises ValueError unless its rows are the main list's rows in the main list's order."""
    meta = json.loads(Path(meta_path).read_text())
    data = (Path(pairs_dir) / meta["file"]).read_bytes()
    checks = [check("sha256 of " + meta["file"], meta["sha256"], hashlib.sha256(data).hexdigest()),
              check("main list named by " + meta["file"],
                    {"file": main_meta["file"], "sha256": main_meta["sha256"]}, meta["adds_to"]),
              check("pseudonym key of " + meta["file"], main_meta["pseudonym"]["key_id"],
                    meta["pseudonym"]["key_id"])]
    reader = csv.reader(io.StringIO(gzip.decompress(data).decode("ascii"), newline=""))
    header = next(reader)
    rows = [r for r in reader]
    checks.append(check("rows of " + meta["file"], meta["rows"], len(rows)))
    checks.append(check("columns of " + meta["file"], [c["name"] for c in meta["columns"]], header))
    if header[:2] != ["owner", "spender"] or len(rows) != pl.n or any(len(r) != len(header) for r in rows):
        raise ValueError(f"{meta['file']}: the header or the rows do not match the main list")
    for k, r in enumerate(rows):
        if pl.index.get(r[0]) != pl.o[k] or pl.index.get(r[1]) != pl.s[k]:
            raise ValueError(f"{meta['file']}: row {k + 2} is not the main list's row {k + 2}")
    pl.add_columns({h: [r[j] for r in rows] for j, h in enumerate(header) if j >= 2})
    return meta, checks


def check(what: str, expected, recomputed) -> dict:
    return {"check": what, "expected": expected, "recomputed": recomputed,
            "equal": same(expected, recomputed)}


# ================================================================================================
# The heuristic and the comparison of two outputs
# ================================================================================================
class Arm:
    """Output of the heuristic on one set of pairs at one limit."""

    def __init__(self, kept: set, root_of: dict, entities: set, summary: dict):
        self.kept, self.root_of, self.entities, self.summary = kept, root_of, entities, summary
        self.members = set(root_of)


def cluster(pl: PairList, sel, cap: int) -> Arm:
    """The heuristic at limit `cap` on the pairs with indices `sel`."""
    o, s = pl.o, pl.s
    sel = list(sel)
    outdeg, indeg = Counter(o[i] for i in sel), Counter(s[i] for i in sel)
    kept = {(o[i], s[i]) for i in sel if outdeg[o[i]] <= cap and indeg[s[i]] <= cap}
    parent: dict = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for a, b in kept:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb
    root_of = {x: find(x) for x in list(parent)}
    groups: dict = {}
    for x, r in root_of.items():
        groups.setdefault(r, []).append(x)
    sizes = [len(g) for g in groups.values()]
    summary = {"pairs_between_active_eoas": len(sel),
               "owners_over_limit": sum(1 for v in outdeg.values() if v > cap),
               "spenders_over_limit": sum(1 for v in indeg.values() if v > cap),
               "pairs_dropped_by_limit": len(sel) - len(kept),
               "pairs_kept": len(kept), "addresses": len(root_of), "entities": len(groups),
               "entities_of_two": sum(1 for z in sizes if z == 2),
               "entities_of_three_to_ten": sum(1 for z in sizes if 3 <= z <= 10),
               "entities_over_ten": sum(1 for z in sizes if z > 10),
               "largest_entity": max(sizes) if sizes else 0}
    return Arm(kept, root_of, {frozenset(g) for g in groups.values()}, summary)


def arm(pl: PairList, tag: str, sel_fn, cap: int) -> Arm:
    """Memoised `cluster`: `tag` names the selection, `sel_fn()` gives it."""
    key = (tag, cap)
    if key not in pl.memo:
        pl.memo[key] = cluster(pl, sel_fn(), cap)
    return pl.memo[key]


def _share(num, den):
    return None if den == 0 else float(num) / float(den)


def reading(shares: list) -> str:
    if any(x is None for x in shares):
        return UNDEFINED
    if any(x >= MOVES_SHARE for x in shares):
        return "moves"
    if all(x < BARELY_SHARE for x in shares):
        return "barely"
    return "small"


def verdict(upper: str, lower: str) -> str:
    if lower == "moves":
        return "moves"
    if upper == "moves":
        return NOT_ATTRIBUTED
    return upper


def compare(a: Arm, b: Arm) -> dict:
    """Arm a against arm b (the comparison restated in the module docstring)."""
    both = len(a.kept & b.kept)
    only_a, only_b = len(a.kept) - both, len(b.kept) - both
    ma, mb = a.members, b.members
    common = ma & mb
    addr_a, addr_b, addr_both = len(ma - mb), len(mb - ma), len(common)
    ident = len(a.entities & b.entities)
    ea, eb = len(a.entities), len(b.entities)
    links = {(a.root_of[x], b.root_of[x]) for x in common}
    na, nb = Counter(x for x, _ in links), Counter(y for _, y in links)
    changed = sum(1 for x in common if na[a.root_of[x]] > 1 or nb[b.root_of[x]] > 1)
    out = {
        "pairs_only_in_first": only_a, "pairs_only_in_second": only_b, "pairs_in_both": both,
        "pairs_differing_share": _share(only_a + only_b, only_a + only_b + both),
        "addresses_only_in_first": addr_a, "addresses_only_in_second": addr_b,
        "addresses_in_both": addr_both,
        "addresses_differing_share": _share(addr_a + addr_b, addr_a + addr_b + addr_both),
        "entities_first": ea, "entities_second": eb, "entities_identical": ident,
        "entities_differing_share": _share(ea + eb - 2 * ident, ea + eb - ident),
        "common_addresses_changing_entity": changed,
        "common_addresses_changing_entity_share": _share(changed, len(common)),
        "first_entities_joining_several_second_entities": sum(1 for v in na.values() if v > 1),
        "second_entities_joining_several_first_entities": sum(1 for v in nb.values() if v > 1),
    }
    out["reading"] = reading([out[k] for k in SHARES])
    return out


def several(raw: Arm, other: Arm) -> int:
    """Raw entities whose addresses, among those clustered in both arms, meet several entities
    of the other arm."""
    links = {(raw.root_of[x], other.root_of[x]) for x in raw.members & other.members}
    return sum(1 for v in Counter(x for x, _ in links).values() if v >= 2)


# ================================================================================================
# Recounts, one per kind of result file
# ================================================================================================
def counts(pl: PairList, col: str) -> dict:
    c = Counter(pl.cols[col])
    return {k: c.get(k, 0) for k in CLASSES}


def candidates_block(pl: PairList) -> dict:
    rp = pl.flag("registry_positive") if pl.has("registry_positive") else None
    out = {"pairs": pl.n, "addresses": pl.n_nodes}
    if rp is not None:
        out["with_a_positive_registry_record"] = sum(rp)
        out["without"] = pl.n - sum(rp)
    return out


def three_arms(pl: PairList, col: str, cap: int, prefix: str = "") -> dict:
    cls = pl.cols[col]
    return {"raw": arm(pl, "raw", lambda: range(pl.n), cap),
            "no_forged": arm(pl, f"{prefix}{col}:no_forged",
                             lambda: [i for i in range(pl.n) if cls[i] != FG], cap),
            "owner_caused": arm(pl, f"{prefix}{col}:owner_caused",
                                lambda: [i for i in range(pl.n) if cls[i] == OC], cap)}


def at_limit(pl: PairList, cap: int) -> dict:
    """The attribution's arms, comparisons and counts at one limit (limit_sensitivity's at_limit)."""
    cls = pl.cols["class"]
    arms = three_arms(pl, "class", cap)
    comparisons = {name: compare(arms[x], arms[y]) for name, (x, y) in AA_COMPARISONS.items()}
    outdeg, indeg = Counter(pl.o), Counter(pl.s)
    forged = [i for i in range(pl.n) if cls[i] == FG]
    sp_over = [indeg[pl.s[i]] > cap for i in forged]
    ow_over = [outdeg[pl.o[i]] > cap for i in forged]
    raw, nf = arms["raw"], arms["no_forged"]
    suppressed = nf.kept - raw.kept
    cls_of = {(pl.o[i], pl.s[i]): cls[i] for i in range(pl.n)}
    lower, upper = comparisons[AA_LOWER]["reading"], comparisons[AA_UPPER]["reading"]
    return {
        "limit": cap, "arms": {k: x.summary for k, x in arms.items()}, "comparisons": comparisons,
        "forged_pairs": {
            "pairs": len(forged),
            "kept_in_raw": sum(1 for a, b in zip(sp_over, ow_over) if not a and not b),
            "removed_because_the_spender_is_over_the_limit": sum(sp_over),
            "removed_because_only_the_owner_is_over_the_limit":
                sum(1 for a, b in zip(sp_over, ow_over) if not a and b)},
        "effects": {
            "pairs_removed_from_the_output_by_forged_pairs": len(suppressed),
            "of_which_owner_caused": sum(1 for p in suppressed if cls_of[p] == OC),
            "raw_entities_holding_several_no_forged_entities": several(raw, nf),
            "forged_pairs_in_the_raw_output": sum(1 for i in forged
                                                  if (pl.o[i], pl.s[i]) in raw.kept)},
        "unresolved_pairs": {"pairs": sum(1 for c in cls if c == UN),
                             "in_the_raw_output": sum(1 for i in range(pl.n) if cls[i] == UN
                                                      and (pl.o[i], pl.s[i]) in raw.kept)},
        "reading_lower_bound": lower, "reading_upper_bound": upper, "verdict": verdict(upper, lower),
    }


def recount_attribution(pl: PairList) -> dict:
    ten = at_limit(pl, LIMIT_OF_RECORD)
    cls = pl.cols["class"]
    forged = [i for i in range(pl.n) if cls[i] == FG]
    indeg = Counter(pl.s)
    per_spender = Counter(pl.s[i] for i in forged)
    out = {"degree_limit": LIMIT_OF_RECORD, "candidates": candidates_block(pl),
           "pairs": counts(pl, "class"),
           "forged_pairs": dict(ten["forged_pairs"]),
           "effects": ten["effects"], "unresolved_pairs": ten["unresolved_pairs"],
           "arms": ten["arms"], "comparisons": ten["comparisons"],
           "reading_lower_bound": ten["reading_lower_bound"],
           "reading_upper_bound": ten["reading_upper_bound"], "verdict": ten["verdict"]}
    f = out["forged_pairs"]
    f["share_of_candidate_pairs"] = _share(len(forged), pl.n)
    f["distinct_spenders"] = len({pl.s[i] for i in forged})
    f["distinct_owners"] = len({pl.o[i] for i in forged})
    f["most_owners_named_by_one_spender"] = max(per_spender.values()) if forged else 0
    f["spender_within_the_limit"] = sum(1 for i in forged if indeg[pl.s[i]] <= LIMIT_OF_RECORD)
    if pl.has("registry_positive"):
        rp = pl.flag("registry_positive")
        without = [i for i in range(pl.n) if not rp[i]]
        f["share_of_pairs_without_a_positive_registry_record"] = _share(len(forged), len(without))
        c = Counter(cls[i] for i in without)
        out["pairs_without_a_positive_registry_record"] = {k: c.get(k, 0) for k in CLASSES}
    return out


def recount_limits(pl: PairList) -> dict:
    per = {str(L): at_limit(pl, L) for L in LIMITS}
    verdicts = {k: v["verdict"] for k, v in per.items()}
    return {"limits": list(LIMITS), "limit_of_record": LIMIT_OF_RECORD,
            "candidates": candidates_block(pl), "pairs": counts(pl, "class"), "at_limit": per,
            "across_limits": {"verdicts": verdicts,
                              "lower_bound_moves_at": [int(k) for k, v in per.items()
                                                       if v["reading_lower_bound"] == "moves"],
                              "reading": NOT_DEPENDENT if len(set(verdicts.values())) == 1
                              else DEPENDENT}}


def recount_self_authorization(pl: PairList) -> dict:
    forms = [int(x) for x in pl.cols["record_forms"]]
    arms = {name: arm(pl, f"forms:{name}", lambda bits=bits: [i for i in range(pl.n)
                                                             if forms[i] & bits], LIMIT_OF_RECORD)
            for name, bits in SA_ARMS.items()}
    cmp_ = {name: compare(arms[x], arms[y]) for name, (x, y) in SA_COMPARISONS.items()}
    pos = [(m & (A | O)) != 0 for m in forms]
    zero = [(m & (Z | OZ)) != 0 for m in forms]
    imp = [(m & (C | D)) != 0 for m in forms]
    n = range(pl.n)
    return {"degree_limit": LIMIT_OF_RECORD,
            "funnel": {"candidate_pairs": pl.n, "candidate_addresses": pl.n_nodes},
            "forms": {"candidate_pairs": {
                "pairs": pl.n,
                "with_positive_non_impersonator_record": sum(pos),
                "zero_value_only": sum(1 for i in n if not pos[i] and zero[i] and not imp[i]),
                "impersonator_token_only": sum(1 for i in n if not pos[i] and imp[i] and not zero[i]),
                "zero_value_and_impersonator_only": sum(1 for i in n if not pos[i] and zero[i] and imp[i]),
                "registry_positive_record": sum(1 for m in forms if m & A)}},
            "arms": {k: x.summary for k, x in arms.items()}, "comparisons": cmp_,
            "reading_upper_bound": cmp_[SA_UPPER]["reading"],
            "reading_lower_bound": cmp_[SA_LOWER]["reading"],
            "verdict": verdict(cmp_[SA_UPPER]["reading"], cmp_[SA_LOWER]["reading"])}


def e8_column(variant: str) -> str:
    return "class" if variant == "old" else f"e8_{variant}"


def recount_undecided(pl: PairList) -> dict:
    old, primary, listed = pl.cols["class"], pl.cols["e8_primary"], pl.cols["e8_listed"]
    r1, r3 = pl.flag("e8_r1"), pl.flag("e8_r3")
    raw10 = arm(pl, "raw", lambda: range(pl.n), LIMIT_OF_RECORD)
    in_raw = [(pl.o[i], pl.s[i]) in raw10.kept for i in range(pl.n)]
    per_limit = {}
    for cap in LIMITS:
        per_limit[str(cap)] = {}
        for v in E8_VARIANTS:
            arms = three_arms(pl, e8_column(v), cap)
            c = compare(arms["no_forged"], arms["owner_caused"])
            per_limit[str(cap)][v] = {"arms": {k: arms[k].summary for k in ("no_forged", "owner_caused")},
                                      "comparison": c, "reading": c["reading"]}
    ten = per_limit[str(LIMIT_OF_RECORD)]
    n = range(pl.n)
    unres = [old[i] == UN for i in n]
    forged = [old[i] == FG for i in n]
    contradicted = sum(1 for i in n if forged[i] and r3[i])
    l1 = ten["primary"]["reading"]
    return {
        "degree_limit": LIMIT_OF_RECORD, "limits": list(LIMITS),
        "candidates": candidates_block(pl),
        "pairs": {v: counts(pl, e8_column(v)) for v in E8_VARIANTS},
        "raw_arm": raw10.summary,
        "F1": {"forged_pairs": sum(forged), "contradicted_pairs": contradicted,
               "contradicted_in_the_raw_output": sum(1 for i in n if forged[i] and r3[i] and in_raw[i]),
               "reading": HOLDS if contradicted == 0 else f"contradicted for {contradicted} pairs"},
        "resolution": {
            "unresolved_pairs": sum(unres), "in_the_raw_output": sum(1 for i in n if unres[i] and in_raw[i]),
            "by_r1": sum(1 for i in n if unres[i] and r1[i]),
            "by_r3": sum(1 for i in n if unres[i] and r3[i]),
            "by_either": sum(1 for i in n if unres[i] and (r1[i] or r3[i])),
            "by_r1_in_the_raw_output": sum(1 for i in n if unres[i] and r1[i] and in_raw[i]),
            "by_r3_in_the_raw_output": sum(1 for i in n if unres[i] and r3[i] and in_raw[i]),
            "by_either_in_the_raw_output": sum(1 for i in n if unres[i] and (r1[i] or r3[i]) and in_raw[i])},
        "sensitivity_r2": {"pairs_to_owner_caused": sum(1 for i in n if old[i] != OC and listed[i] == OC),
                           "pairs_to_forged": sum(1 for i in n if old[i] != FG and listed[i] == FG),
                           "pairs": counts(pl, "e8_listed")},
        "loss_at_the_limit_of_ten": ten,
        "loss_at_each_limit": {k: {v: {"reading": x[v]["reading"]} for v in x} for k, x in per_limit.items()},
        "readings": {"F1": HOLDS if contradicted == 0 else f"contradicted for {contradicted} pairs",
                     "L0": ten["old"]["reading"], "L1": l1, "L1_text": L1_TEXT.get(l1, l1),
                     "S": ten["listed"]["reading"]},
        "undecided_in_the_raw_output_after_r1_r3": {
            "pairs": sum(1 for i in n if primary[i] == UN and in_raw[i])},
    }


def recount_evidence_kinds(pl: PairList) -> dict:
    primary = pl.cols["e8_primary"]
    spent = pl.flag("w1_allowance_spent_only")
    restricted = [i for i in range(pl.n) if primary[i] == OC]
    raw = arm(pl, "raw", lambda: range(pl.n), LIMIT_OF_RECORD)
    rec = arm(pl, "e8_primary:owner_caused", lambda: restricted, LIMIT_OF_RECORD)
    minus = arm(pl, "e8_primary:owner_caused:without_w1",
                lambda: [i for i in restricted if not spent[i]], LIMIT_OF_RECORD)
    flagged = [(pl.o[i], pl.s[i]) for i in range(pl.n) if spent[i]]
    return {"candidates": candidates_block(pl),
            "classes": {"old": counts(pl, "class"), "primary": counts(pl, "e8_primary")},
            "W1": {"pairs_resting_only_on_allowance_spent": len(flagged),
                   "of_which_in_the_raw_output": sum(1 for p in flagged if p in raw.kept),
                   "of_which_in_the_restricted_output": sum(1 for p in flagged if p in rec.kept),
                   "record_vs_without_allowance_spent": compare(rec, minus)},
            "W2": {"forged_pairs": sum(1 for c in primary if c == FG)}}


def recount_defence(pl: PairList) -> dict:
    cls = pl.cols["class"]
    n = range(pl.n)
    admit = {"raw": [True] * pl.n, "owner_caused": [c == OC for c in cls],
             "no_forged": [c != FG for c in cls], "strict": pl.flag("registry_positive")}
    for f in E11_FILTERS[1:]:
        admit[f] = pl.flag(f"e11_{f}")
    arms = {name: arm(pl, f"e11:{name}" if name in E11_FILTERS else
                      {"raw": "raw", "owner_caused": "class:owner_caused",
                       "no_forged": "class:no_forged"}[name],
                      lambda k=k: [i for i in n if k[i]], LIMIT_OF_RECORD)
            for name, k in admit.items()}
    forged_pairs = {(pl.o[i], pl.s[i]) for i in n if cls[i] == FG}
    oc_in_raw = {(pl.o[i], pl.s[i]) for i in n if cls[i] == OC} & arms["raw"].kept
    comparisons, filters = {}, {}
    for f in E11_FILTERS:
        comparisons[f] = {ref: compare(arms[f], arms[ref]) for ref in E11_REFERENCES}
        k = admit[f]
        by = Counter(cls[i] for i in n if k[i])
        filters[f] = {
            "candidate_pairs_kept_by_class": {c: by.get(c, 0) for c in CLASSES},
            "forged_pairs_kept": by.get(FG, 0),
            "forged_pairs_in_its_output": len(arms[f].kept & forged_pairs),
            "owner_caused_pairs_removed": sum(1 for i in n if not k[i] and cls[i] == OC),
            "owner_caused_pairs_of_the_raw_output_missing_from_its_output": len(oc_in_raw - arms[f].kept),
            "admits_forged_pairs": by.get(FG, 0) > 0,
            "against_the_rule": AGAINST_THE_RULE.get(comparisons[f]["owner_caused"]["reading"],
                                                     comparisons[f]["owner_caused"]["reading"]),
        }
    return {"degree_limit": LIMIT_OF_RECORD, "candidates": candidates_block(pl),
            "pairs": counts(pl, "class"), "arms": {k: x.summary for k, x in arms.items()},
            "comparisons": comparisons, "filters": filters}


def recount_special(pl: PairList) -> dict:
    cls, primary = pl.cols["class"], pl.cols["e8_primary"]
    ow, sp = pl.flag("owner_below_0x10000"), pl.flag("spender_below_0x10000")
    special = {pl.o[i] for i in range(pl.n) if ow[i]} | {pl.s[i] for i in range(pl.n) if sp[i]}
    touching = [pl.o[i] in special or pl.s[i] in special for i in range(pl.n)]
    sel = {"raw": lambda i: True, "no_forged": lambda i: cls[i] != FG,
           "owner_caused": lambda i: cls[i] == OC, "no_forged_e8": lambda i: primary[i] != FG,
           "owner_caused_e8": lambda i: primary[i] == OC}
    tags = {"raw": "raw", "no_forged": "class:no_forged", "owner_caused": "class:owner_caused",
            "no_forged_e8": "e8_primary:no_forged", "owner_caused_e8": "e8_primary:owner_caused"}
    arms_out, total, named = {}, 0, set()
    for name, ok in sel.items():
        arms_out[name] = {"candidate_pairs_touching": sum(1 for i in range(pl.n) if touching[i] and ok(i)),
                          "limits": {}}
        for lim in LIMITS:
            x = arm(pl, tags[name], lambda ok=ok: [i for i in range(pl.n) if ok(i)], lim)
            kept = sum(1 for o, s in x.kept if o in special or s in special)
            roots = {x.root_of[a] for a in special if a in x.root_of}
            addrs = sum(1 for a, r in x.root_of.items() if r in roots)
            arms_out[name]["limits"][str(lim)] = {"kept_pairs": kept, "entities": len(roots),
                                                  "addresses_in_those_entities": addrs}
            total += kept
            if kept:
                named.add(f"{name} at L={lim}")
    cmp_out, changed = {}, []
    for lim in LIMITS:
        cmp_out[str(lim)] = {}
        for cname, (x, y) in SPECIAL_COMPARISONS.items():
            row = {}
            for variant in ("with", "without"):
                def pick(name, variant=variant):
                    return [i for i in range(pl.n) if sel[name](i) and (variant == "with" or not touching[i])]
                ax = arm(pl, f"special:{variant}:{tags[x]}", lambda x=x, pick=pick: pick(x), lim)
                ay = arm(pl, f"special:{variant}:{tags[y]}", lambda y=y, pick=pick: pick(y), lim)
                c = compare(ax, ay)
                row[variant] = {k: c[k] for k in SHARES} | {"reading": c["reading"]}
            if row["with"]["reading"] != row["without"]["reading"]:
                changed.append(f"{cname} at L={lim}")
            cmp_out[str(lim)][cname] = row
    return {"candidate_pairs": pl.n, "candidate_pairs_touching": sum(touching),
            "arms": arms_out, "comparisons_with_and_without_them": cmp_out,
            "labels_that_change_without_them": changed,
            "classes": {"old": counts(pl, "class"), "primary": counts(pl, "e8_primary")},
            "reading": NONE_FOUND if total == 0 else "found in: " + "; ".join(sorted(named))}


def _bucket(k: int) -> str:
    return "1" if k == 1 else "2-10" if k <= 10 else "11-100" if k <= 100 else "over 100"


def fs_group(pl: PairList, idx: list[int]) -> dict:
    """Pair and sender counts of one group of forged pairs (forged_senders.summarise, the parts
    that rest on pairs)."""
    fcls, frel = pl.cols["fs_class"], pl.cols["fs_related"]
    by_sender: dict = {}
    for i in idx:
        by_sender.setdefault(pl.s[i], []).append(fcls[i])
    sender_class = {s: "poisoning" if "poisoning" in cs else "related" if "related" in cs else "other"
                    for s, cs in by_sender.items()}
    pc = Counter(fcls[i] for i in idx)
    sc = Counter(sender_class.values())
    return {"pairs": len(idx), "senders": len(by_sender), "owners": len({pl.o[i] for i in idx}),
            "pairs_by_class": {c: pc.get(c, 0) for c in FS_CLASSES},
            "pairs_related": sum(1 for i in idx if frel[i] == "1"),
            "senders_by_class": {c: sc.get(c, 0) for c in FS_CLASSES},
            "senders_by_number_of_owners": dict(sorted(Counter(_bucket(len(cs))
                                                               for cs in by_sender.values()).items())),
            "pairs_by_class_of_their_sender": {c: sum(len(cs) for s, cs in by_sender.items()
                                                      if sender_class[s] == c) for c in FS_CLASSES}}


def recount_forged_senders(pl: PairList) -> dict:
    cls = pl.cols["class"]
    forged = [i for i in range(pl.n) if cls[i] == FG]
    if any(pl.cols["fs_class"][i] == "" for i in forged):
        raise ValueError("a forged pair has no sender class")
    raw = arm(pl, "raw", lambda: range(pl.n), LIMIT_OF_RECORD)
    indeg = Counter(pl.s)
    kept = [i for i in forged if (pl.o[i], pl.s[i]) in raw.kept]
    wide = [i for i in forged if indeg[pl.s[i]] > LIMIT_OF_RECORD]
    narrow = [i for i in forged if indeg[pl.s[i]] <= LIMIT_OF_RECORD]
    return {"forged": {"candidate_pairs": pl.n, "forged_pairs": len(forged), "kept_in_raw": len(kept),
                       "distinct_spenders": len({pl.s[i] for i in forged}),
                       "distinct_owners": len({pl.o[i] for i in forged})},
            "description": {"all_forged_pairs": fs_group(pl, forged),
                            "in_the_raw_output": fs_group(pl, kept),
                            "sender_within_the_limit": fs_group(pl, narrow),
                            "sender_over_the_limit": fs_group(pl, wide)}}


def recount_two_sided(pl: PairList) -> dict:
    """E15: the two-sided arm (ts_draws), its output and comparisons, from the lists."""
    cls = pl.cols["class"]
    draws, kept_col = pl.flag("ts_draws"), pl.flag("ts_kept")
    two_idx = [i for i in range(pl.n) if draws[i]]
    two = arm(pl, "ts_draws", lambda: two_idx, LIMIT_OF_RECORD)
    if two.kept != {(pl.o[i], pl.s[i]) for i in range(pl.n) if kept_col[i]}:
        raise ValueError("ts_kept is not the set of kept pairs of the two-sided arm")
    refs = {"no_forged": arm(pl, "class:no_forged",
                             lambda: [i for i in range(pl.n) if cls[i] != FG], LIMIT_OF_RECORD)}
    if pl.has("e8_primary") != pl.has("w1_allowance_spent_only"):
        raise ValueError("E_minus needs both e8_primary and w1_allowance_spent_only")
    if pl.has("e8_primary", "w1_allowance_spent_only"):
        prim, spent = pl.cols["e8_primary"], pl.flag("w1_allowance_spent_only")
        refs["E_minus"] = arm(pl, "E_minus", lambda: [i for i in range(pl.n)
                                                      if prim[i] == OC and not spent[i]],
                              LIMIT_OF_RECORD)
    two_pairs = {(pl.o[i], pl.s[i]) for i in two_idx}
    comparisons = {f"{r}_vs_two_sided": compare(a, two) for r, a in refs.items()}
    kept_share = {}
    for r, a in refs.items():
        both = len(a.kept & two_pairs)
        kept_share[r] = {"kept_pairs": len(a.kept), "of_which_two_sided": both,
                         "share": both / len(a.kept) if a.kept else 0.0}
    classes = {c: {"pairs": sum(1 for i in two_idx if cls[i] == c),
                   "kept": sum(1 for i in range(pl.n) if kept_col[i] and cls[i] == c)}
               for c in sorted(set(cls))}
    return {"two_sided": {"pairs": len(two_idx), "kept": len(two.kept), "output": two.summary},
            "comparisons": comparisons, "readings": {k: v["reading"] for k, v in comparisons.items()},
            "kept_pairs_of_reference_in_two_sided": kept_share, "classes": classes,
            "candidate_pairs": pl.n}


RECOUNT = {"approval_attribution": recount_attribution, "limit_sensitivity": recount_limits,
           "self_authorization": recount_self_authorization, "undecided_pairs": recount_undecided,
           "evidence_kinds": recount_evidence_kinds, "defence_baselines": recount_defence,
           "special_accounts": recount_special, "forged_senders": recount_forged_senders,
           "two_sided": recount_two_sided}


# ================================================================================================
# Comparison with the result files
# ================================================================================================
def same(a, b) -> bool:
    """Equal values of the same JSON type (True is not 1, 1 is not 1.0)."""
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    return type(a) is type(b) and a == b


def leaves(tree, prefix=()):
    """(path, value) of every leaf; a list is a leaf."""
    if isinstance(tree, dict):
        for k, v in tree.items():
            yield from leaves(v, prefix + (str(k),))
    else:
        yield prefix, tree


def json_path(path: tuple) -> str:
    return "$" + "".join(f".{k}" if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) else f"[{json.dumps(k)}]"
                         for k in path)


_MISSING = object()


def lookup(tree, path: tuple):
    for k in path:
        if not isinstance(tree, dict) or k not in tree:
            return _MISSING
        tree = tree[k]
    return tree


def reason_for(path: tuple) -> str:
    best, best_len = DEFAULT_REASON, -1
    for prefix, why in REASONS:
        if len(prefix) <= len(path) and len(prefix) > best_len and all(
                p == "*" or p == q for p, q in zip(prefix, path)):
            best, best_len = why, len(prefix)
    return best


def compare_with(recomputed: dict, result: dict) -> tuple[list, list]:
    """Comparisons (path, expected, recomputed, equal) of every recomputed leaf, and the leaves of
    the result file that were not recomputed, grouped by reason."""
    rows, done = [], set()
    for path, mine in leaves(recomputed):
        theirs = lookup(result, path)
        done.add(path)
        rows.append({"path": json_path(path),
                     "expected": None if theirs is _MISSING else theirs,
                     "recomputed": mine,
                     "equal": theirs is not _MISSING and same(theirs, mine)})
    left: dict = {}
    for path, _ in leaves(result):
        if path not in done:
            left.setdefault(reason_for(path), []).append(json_path(path))
    return rows, [{"reason": k, "fields": v} for k, v in sorted(left.items())]


def recount_chain(meta_path: Path, pairs_dir: Path, results_dir: Path) -> dict:
    """Every recount for one chain's list against the result files its metadata names."""
    meta = json.loads(Path(meta_path).read_text())
    pl, integrity = read_list(meta, pairs_dir)
    out = {"chain": meta["chain"], "pairs_file": meta["file"], "integrity": integrity, "results": {}}
    artefacts = dict(meta["artefacts_of_record"])
    added_path = Path(pairs_dir) / (meta["file"].removesuffix(".csv.gz") + "_added.json")
    if added_path.exists():
        added, more = read_added(added_path, meta, pl, pairs_dir)
        integrity.extend(more)
        out["added_file"] = added["file"]
        for kind, ref in added["artefacts_of_record"].items():
            if kind in artefacts and artefacts[kind] != ref:
                raise ValueError(f"{added['file']} and {meta['file']} name different {kind} files")
            artefacts[kind] = ref
    else:
        out["added_file"] = None
        out["added_note"] = (f"no {added_path.name} in the pairs directory; the columns it adds "
                             "and the result files it names are not recounted")
    for kind, ref in sorted(artefacts.items()):
        path = Path(results_dir) / ref["file"]
        entry = {"file": ref["file"]}
        if not path.exists():
            integrity.append(check(f"result file {ref['file']} present", True, False))
            continue
        data = path.read_bytes()
        integrity.append(check(f"sha256 of {ref['file']}", ref["sha256"], hashlib.sha256(data).hexdigest()))
        fn = RECOUNT.get(kind)
        if fn is None or not pl.has(*NEEDS[kind]):
            entry["not_recounted"] = ("no recount for this kind of result file" if fn is None
                                      else "the list lacks a column it needs")
            out["results"][kind] = entry
            continue
        rows, left = compare_with(fn(pl), json.loads(data))
        entry.update({"compared": len(rows), "equal": sum(r["equal"] for r in rows),
                      "comparisons": rows, "not_recomputed": left})
        out["results"][kind] = entry
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pairs-dir", required=True)
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--out", required=True, help="report JSON (counts only)")
    ap.add_argument("--chain", action="append", default=None, help="only these chains")
    a = ap.parse_args(argv)
    # "adds_to" marks a list of added columns, "main_list" a list of records
    # (recomputed by rederive_matched_controls.py).
    metas = [p for p in sorted(Path(a.pairs_dir).glob("pairs_*.json"))
             if not {"adds_to", "main_list"} & set(json.loads(p.read_text()))]
    if a.chain:
        metas = [p for p in metas if json.loads(p.read_text())["chain"] in a.chain]
    if not metas:
        print(f"no pairs_*.json in {a.pairs_dir}", file=sys.stderr)
        return 2
    t0 = time.time()
    chains = {}
    for p in metas:
        rep = recount_chain(p, Path(a.pairs_dir), Path(a.results_dir))
        chains[p.stem] = rep
        if rep.get("added_note"):
            print(f"{rep['chain']}: {rep['added_note']}", flush=True)
        c = sum(r.get("compared", 0) for r in rep["results"].values())
        e = sum(r.get("equal", 0) for r in rep["results"].values())
        bad = sum(not x["equal"] for x in rep["integrity"])
        print(f"{rep['chain']}: {e} of {c} counts equal, {bad} integrity check(s) failed", flush=True)
    compared = sum(r.get("compared", 0) for c in chains.values() for r in c["results"].values())
    equal = sum(r.get("equal", 0) for c in chains.values() for r in c["results"].values())
    integrity_failed = sum(not x["equal"] for c in chains.values() for x in c["integrity"])
    report = {"what": "recount of the result files from the released pair lists; see the header "
                      "of verification/recount_from_pairs.py",
              "compared": compared, "equal": equal, "disagreements": compared - equal,
              "integrity_checks_failed": integrity_failed, "lists": chains,
              "seconds": round(time.time() - t0, 1),
              "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(report, indent=1) + "\n")
    print(f"all lists: {equal} of {compared} counts equal, {integrity_failed} integrity check(s) "
          f"failed -> {a.out}")
    return 0 if equal == compared and integrity_failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
