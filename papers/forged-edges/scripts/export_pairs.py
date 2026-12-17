#!/usr/bin/env python3
"""Pseudonymised list of the candidate pairs of the self-authorization heuristic, for release.

Purpose
-------
A reader without the raw corpus (hundreds of GB of Approval and Transfer logs) should be able to
check the counts of the tables. This script writes, per chain, one row per candidate pair of the
self-authorization heuristic with the pair's classes and flags, its two addresses replaced by
keyed pseudonyms. `verification/recount_from_pairs.py` recomputes the counts of the result files
from those lists alone.

How the pairs are rebuilt
-------------------------
Offline, with the functions of record: `limit_sensitivity.pair_classes` (the steps of
`approval_attribution.run`: scan, account kinds, exchange labels, records, receipts, pair
classes) with the account kinds and receipts read from the caches only. Two of the functions it
calls (`self_authorization.candidates`, `approval_attribution.collect_rows`) are wrapped while it
runs so that their unchanged outputs (the candidate addresses, the records and the chunk list) are
kept; nothing they compute is altered, and the wrappers are removed afterwards.

Columns attached where the chain has the artefact of record, each with the functions and caches
of its script, offline:
  E8   (`undecided_pairs.run`, its `build` step replaced by the pairs rebuilt above): the classes
       after R1, R3 and F1 (`primary`), after R1 alone (`r1_only`), after R2 (`listed`), and the
       pair flags R1 and R3. Transaction bodies and state calls from `data/transactions/` and
       `data/calls/`; the token list of R2 with its pinned SHA-256.
  W1   (`evidence_kinds.pair_evidence`, `spent_only_mask`): the pair rests only on
       `allowance_spent` under the E8 classes.
  E11  (`defence_baselines.collect_values`, `judge_rows`, `survivors`): whether each filter
       admits the pair. Allowances from `data/state/`; one more pass over the Approval window
       reads the values of the records.
  sender class of forged pairs (`forged_senders`): only with `--transfers-dir`, because it needs
       a scan of the whole Transfer corpus of the chain (offline, but as heavy as that run).
  below 0x10000 (`special_accounts.SPECIAL_BELOW`): from the address itself; every candidate
       address is an active EOA by construction, so this is the script's definition.
Before anything is written, every attached column is checked against its artefact of record:
the class counts, number of addresses and arms at the limit of ten against
`approval_attribution_<chain>_w*.json` (`limit_sensitivity.validate`), every limit against
`limit_sensitivity_*`, the arms of `self_authorization_*`, and for each other column the counts
its artefact holds. Any difference raises and nothing is written.

Pseudonyms
----------
`a_` + the first 20 hex characters of HMAC-SHA256(key, chain + ":" + lower-case address). The key
is 32 random bytes in `/Volumes/Crucial X9/forged_edges_runs/release/pseudonym_key`, created with
`secrets.token_bytes` only when absent; it is never printed or written elsewhere, and neither is
the mapping. Two addresses with one pseudonym raise. The output is scanned for any `0x` followed by
40 hex characters and for the hex of any candidate address before it is written.

Inputs: the Approval window on disk, the caches named above, the artefacts of record in
`results/`. Outputs (outside the repository): `pairs_<chain>.csv.gz` (one row per candidate pair,
sorted by owner and spender pseudonym, gzip without name or time, so the bytes depend only on the
data and the key) and `pairs_<chain>.json` (counts, column definitions, SHA-256 of the csv.gz,
key id, the artefacts of record and their SHA-256). `_arbiscan` is added to both names for that
label source.
Failure modes (all loud): a missing cache entry (LookupError from `account_status`, or a failed
check for receipts, bodies, state calls and allowances); a missing artefact of record for the
attribution or the limits (FileNotFoundError); any disagreement with an artefact (ExportError);
a pseudonym collision or an address in the output (ExportError); a key file of the wrong length
(ValueError). Any network connection raises (sockets are disabled in `main`).
Complexity: as the runs of record: two passes over the Approval window (three with E11), O(rows);
then one clustering per arm and limit, O(pairs + nodes). Memory as `limit_sensitivity.py`.
Limitations: the column sets differ by chain (E8, W1 and E11 exist for Arbitrum One and Optimism
only). Record-level counts (records, receipts, permits, transaction senders, tokens, blocks) are
not in the lists. File modes are not enforced on an exFAT volume; the key file is created with
mode 0600 where the file system keeps modes.
Dependencies: numpy, pyarrow, scipy; the scripts named above.
"""
from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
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
import evidence_kinds as ek  # noqa: E402
import forged_senders as fs  # noqa: E402
import limit_sensitivity as lp  # noqa: E402
import self_authorization as sa  # noqa: E402
import special_accounts as spa  # noqa: E402
import undecided_pairs as up  # noqa: E402

ep, dr = sa.ep, sa.dr
REPO = sa.REPO
CHAINS = ("arbitrum-one", "optimism", "base")
RELEASE_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/release")
DEFAULT_KEY = RELEASE_DIR / "pseudonym_key"
DEFAULT_OUT = RELEASE_DIR / "pairs"
DEFAULT_WORKERS = 4
KEY_BYTES = 32
PSEUDONYM_PREFIX, PSEUDONYM_HEX = "a_", 20
PSEUDONYM_RE = re.compile(r"a_[0-9a-f]{20}")
ADDRESS_RE = re.compile(r"0x[0-9a-f]{40}")
LEAK_RE = re.compile(r"0x[0-9a-fA-F]{40}")
HEX_RUN_RE = re.compile(r"[0-9a-fA-F]{40,}")
PSEUDONYM_RULE = ("a_ + first 20 hex characters of HMAC-SHA256(key, chain + ':' + lower-case 0x "
                  "address)")
KEY_ID_RULE = "first 16 hex characters of SHA-256(b'key-id' + key)"
OC, INC, FG, UN = (aa.PAIR_CODE[c] for c in aa.PAIR_CLASSES)
E11_FILTERS = ("no_zero_records", "state_change", "state_consistent")
E8_VARIANTS = ("primary", "r1_only", "listed")
FS_CLASSES = fs.CLASSES
QUIET = {"log": lambda *_: None}

# Order and meaning of the columns. A column is written only when the chain has it.
COLUMNS = {
    "owner": "pseudonym of the owner named by the Approval records (" + PSEUDONYM_RULE + ")",
    "spender": "pseudonym of the spender named by the Approval records",
    "registry_positive": "1 if the pair has an Approval record of a registry token with a positive "
                         "value (class A); such a pair is owner-caused and survives every E11 "
                         "filter, `strict` included (E11 strict = this column)",
    "record_forms": "OR of the class bits of the pair's Approval records in the window: 1 A "
                    "(registry, positive), 2 Z (registry, zero), 4 C (exact impersonator), 8 D "
                    "(decorated impersonator), 16 O (other token, positive), 32 OZ (other token, "
                    "zero); the arms of self_authorization.py select on these bits",
    "class": "pair class of approval_attribution.py: owner_caused, incomplete, forged or unresolved",
    "e8_primary": "class after R1, R3 and F1 of undecided_pairs.py (E8, primary)",
    "e8_r1_only": "class after R1 alone (E8, r1_only)",
    "e8_listed": "class after R1, R3, F1 and R2, the pinned token list (E8, listed; a sensitivity)",
    "e8_r1": "1 if a record of the pair carries a permit signed by the owner (R1); asked only of "
             "unresolved pairs",
    "e8_r3": "1 if a record's transaction was sent to the owner's address by another account (R3); "
             "asked of unresolved and forged pairs",
    "w1_allowance_spent_only": "1 if the pair is owner-caused under the E8 primary classes and its "
                               "only evidence is allowance_spent (evidence_kinds.py, W1)",
    "e11_no_zero_records": "1 if the pair survives the E11 filter no_zero_records "
                           "(defence_baselines.py)",
    "e11_state_change": "1 if the pair survives the E11 filter state_change",
    "e11_state_consistent": "1 if the pair survives the E11 filter state_consistent",
    "fs_class": "for forged pairs, poisoning, related or other (forged_senders.py, k = 4); empty "
                "for other pairs",
    "fs_related": "for forged pairs, 1 if owner and spender exchanged a positive amount of a "
                  "registry token directly; empty for other pairs",
    "owner_below_0x10000": "1 if the owner's address is below 0x10000 (special_accounts.py)",
    "spender_below_0x10000": "1 if the spender's address is below 0x10000",
}
COLUMN_SOURCE = {
    "owner": "self_authorization.candidates", "spender": "self_authorization.candidates",
    "registry_positive": "self_authorization.candidates (class bits)",
    "record_forms": "self_authorization.candidates (class bits)",
    "class": "limit_sensitivity.pair_classes",
    "e8_primary": "undecided_pairs.run, classes_after", "e8_r1_only": "undecided_pairs.classes_after",
    "e8_listed": "undecided_pairs.classes_after", "e8_r1": "undecided_pairs.run (record flags)",
    "e8_r3": "undecided_pairs.run (record flags)",
    "w1_allowance_spent_only": "evidence_kinds.pair_evidence, spent_only_mask",
    "e11_no_zero_records": "defence_baselines.survivors", "e11_state_change": "defence_baselines.survivors",
    "e11_state_consistent": "defence_baselines.survivors",
    "fs_class": "forged_senders.build_indices, describe_record (class rule of summarise)",
    "fs_related": "forged_senders.build_indices (direct transfers)",
    "owner_below_0x10000": "special_accounts.SPECIAL_BELOW", "spender_below_0x10000":
        "special_accounts.SPECIAL_BELOW",
}
COLUMN_GROUP = {"e8_primary": "e8", "e8_r1_only": "e8", "e8_listed": "e8", "e8_r1": "e8",
                "e8_r3": "e8", "w1_allowance_spent_only": "w1", "e11_no_zero_records": "e11",
                "e11_state_change": "e11", "e11_state_consistent": "e11", "fs_class": "fs",
                "fs_related": "fs"}


class ExportError(RuntimeError):
    """A check before writing failed; nothing was written."""


# ================================================================================================
# Key and pseudonyms (pure apart from the key file)
# ================================================================================================
def load_or_create_key(path: Path, create: bool = True) -> bytes:
    """The pseudonym key. Read when the file exists (it must hold exactly KEY_BYTES bytes);
    otherwise, with `create`, made with `secrets.token_bytes` and written with O_EXCL and mode
    0600. Raises FileNotFoundError when absent and `create` is false, ValueError on a wrong
    length. The key is never printed."""
    path = Path(path)
    if path.exists():
        key = path.read_bytes()
        if len(key) != KEY_BYTES:
            raise ValueError(f"{path}: a pseudonym key must be {KEY_BYTES} bytes, found {len(key)}")
        return key
    if not create:
        raise FileNotFoundError(f"no pseudonym key at {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(KEY_BYTES)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        written = 0
        while written < len(key):
            written += os.write(fd, key[written:])
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return key


def key_id(key: bytes) -> str:
    """Identifies a key without revealing it (KEY_ID_RULE)."""
    return hashlib.sha256(b"key-id" + key).hexdigest()[:16]


def pseudonym(key: bytes, chain: str, address: str) -> str:
    """The pseudonym of one address (PSEUDONYM_RULE). Raises ValueError on a malformed address."""
    a = address.lower()
    if not ADDRESS_RE.fullmatch(a):
        raise ValueError("not a 0x-prefixed 20-byte address")
    digest = hmac.new(key, f"{chain}:{a}".encode(), hashlib.sha256).hexdigest()
    return PSEUDONYM_PREFIX + digest[:PSEUDONYM_HEX]


def pseudonymise(key: bytes, chain: str, addresses: list[str]) -> list[str]:
    """Pseudonyms of `addresses`, in order. Raises ExportError when two different addresses get
    the same pseudonym (no address is named in the message)."""
    seen: dict[str, str] = {}
    out = []
    for a in addresses:
        p = pseudonym(key, chain, a)
        prev = seen.setdefault(p, a.lower())
        if prev != a.lower():
            raise ExportError(f"pseudonym collision on {chain}: two addresses map to one pseudonym")
        out.append(p)
    return out


def assert_no_leak(text: str, addresses_hex: set[str]) -> None:
    """Raise ExportError if `text` holds `0x` + 40 hex characters, or the 40 hex characters of
    any address in `addresses_hex` (lower case, without 0x) anywhere in a longer hex run."""
    if LEAK_RE.search(text):
        raise ExportError("the output holds a 0x-prefixed 20-byte value; nothing is written")
    for m in HEX_RUN_RE.finditer(text):
        run = m.group().lower()
        if any(run[i:i + 40] in addresses_hex for i in range(len(run) - 39)):
            raise ExportError("the output holds the hex of a candidate address; nothing is written")


# ================================================================================================
# Helpers
# ================================================================================================
def refuse_network(*_a, **_k):
    """Stands in for every RPC call: the export is offline."""
    raise RuntimeError("network access is disabled in export_pairs.py")


def forbid_network() -> None:
    """Make every socket connection and name lookup in this process raise."""
    import socket
    socket.socket.connect = refuse_network                      # type: ignore[assignment]
    socket.socket.connect_ex = refuse_network                   # type: ignore[assignment]
    socket.create_connection = refuse_network                   # type: ignore[assignment]
    socket.getaddrinfo = refuse_network                         # type: ignore[assignment]


@contextlib.contextmanager
def capturing(module, name: str, store: list):
    """Replace `module.name` by a wrapper that calls the original unchanged and appends
    (args, kwargs, result) to `store`; restore it on exit."""
    original = getattr(module, name)

    def wrapper(*a, **k):
        out = original(*a, **k)
        store.append((a, k, out))
        return out
    setattr(module, name, wrapper)
    try:
        yield store
    finally:
        setattr(module, name, original)


@contextlib.contextmanager
def replaced(module, name: str, value):
    """Set `module.name` to `value` for the duration of the block."""
    original = getattr(module, name)
    setattr(module, name, value)
    try:
        yield
    finally:
        setattr(module, name, original)


def plain(x):
    """A JSON round trip, so that numpy scalars and tuples compare as the artefacts hold them."""
    return json.loads(json.dumps(x, default=lambda o: o.tolist() if hasattr(o, "tolist") else str(o)))


class Checks:
    """Named pass/fail checks; `raise_if_failed` names the failed ones (never their values)."""

    def __init__(self):
        self.items: dict[str, bool] = {}

    def equal(self, name: str, mine, theirs) -> None:
        self.items[name] = plain(mine) == plain(theirs)

    def true(self, name: str, cond) -> None:
        self.items[name] = bool(cond)

    def raise_if_failed(self, chain: str) -> None:
        failed = [k for k, v in self.items.items() if not v]
        if failed:
            raise ExportError(f"{chain}: {len(failed)} check(s) failed, nothing is written: "
                              + ", ".join(failed))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def artefact_name(kind: str, chain: str, labels: str, window: list) -> str:
    """File name of the artefact of record of one kind (never _PILOT or _VALIDATION_FAILED)."""
    if kind == "self_authorization":
        return sa.artefact_name(chain, labels, window, False, True)
    return aa.artefact_name(chain, labels, window, False, True, stem=kind)


ARTEFACT_KINDS = ("approval_attribution", "limit_sensitivity", "self_authorization",
                  "undecided_pairs", "evidence_kinds", "defence_baselines", "special_accounts",
                  "forged_senders")
REQUIRED_KINDS = ("approval_attribution", "limit_sensitivity")


def find_artefacts(artefacts_dir: Path, chain: str, labels: str, window: list) -> dict:
    """{kind: path} of the artefacts of record present for the window. Raises FileNotFoundError
    when one of REQUIRED_KINDS is missing."""
    out = {}
    for kind in ARTEFACT_KINDS:
        p = Path(artefacts_dir) / artefact_name(kind, chain, labels, window)
        if p.exists():
            out[kind] = p
    for kind in REQUIRED_KINDS:
        if kind not in out:
            raise FileNotFoundError(f"no artefact of record {artefact_name(kind, chain, labels, window)} "
                                    f"in {artefacts_dir}")
    return out


# ================================================================================================
# Rebuild (offline, functions of record)
# ================================================================================================
def rebuild(chain: str, chain_dir: Path, token_results_dir: Path, artefacts_dir: Path,
            cache_dir: Path, status_fn, labels: str = "dune", workers: int = DEFAULT_WORKERS,
            min_coverage: float = sa.DEFAULT_MIN_COVERAGE, labels_dir: Path = dr.LABELS_DIR,
            listed_fn=None, transfers_dir: Path | None = None, with_e11: bool = True,
            log=print) -> dict:
    """Candidate pairs, their classes and every attachable column, each checked against its
    artefact of record. Nothing is written. Returns nodes (hex addresses), o_ids, s_ids, the
    columns (name -> list of str), the artefacts used, the checks, counts and the columns left out
    with the reason. Raises ExportError on any failed check (see the module docstring).

    `status_fn(addresses) -> ({address: kind}, stats)` must be offline. `listed_fn() -> (tokens,
    provenance)` gives the token list of R2 (default: the pinned list of `undecided_pairs`).
    `transfers_dir`: the Transfer corpus of the chain; the sender classes are attached only with it.
    """
    t0 = time.time()
    cache_dir = Path(cache_dir)
    window = sa.recent_window(chain_dir)["window"]
    paths = find_artefacts(artefacts_dir, chain, labels, window)
    art = {k: json.loads(p.read_text()) for k, p in paths.items()}
    used: dict[str, Path] = {}
    checks = Checks()
    left_out: dict[str, str] = {}
    receipt_cache = cache_dir / "receipts" / f"{chain}.jsonl"
    store_receipts: dict = {}

    def receipts_fn(hashes):
        have, stats = aa.fetch_receipts(hashes, [], refuse_network, receipt_cache, offline=True,
                                        **QUIET)
        store_receipts["have"] = have
        return have, stats

    cand_calls: list = []
    row_calls: list = []
    with capturing(sa, "candidates", cand_calls), capturing(aa, "collect_rows", row_calls):
        pc = lp.pair_classes(chain, chain_dir, token_results_dir, status_fn, receipts_fn, labels,
                             workers, None, min_coverage, labels_dir, log)
    if len(cand_calls) != 1 or len(row_calls) != 1:
        raise ExportError(f"{chain}: expected one call each of candidates and collect_rows, got "
                          f"{len(cand_calls)} and {len(row_calls)}")
    cand = cand_calls[0][2]
    jobs, rows = row_calls[0][0][0], row_calls[0][2]
    receipts = store_receipts.get("have", {})
    o_ids, s_ids, n_nodes, codes = pc["o_ids"], pc["s_ids"], pc["n_nodes"], pc["codes"]
    nodes, masks = cand["nodes"], cand["masks"]
    m = len(codes)
    has_a = (masks & ep.A) != 0
    need_idx = np.flatnonzero(~has_a)
    checks.true("candidate ids are those of the captured candidates",
                np.array_equal(cand["o_ids"], o_ids) and np.array_equal(cand["s_ids"], s_ids)
                and len(nodes) == n_nodes)
    log(f"{chain}: {m:,} candidate pairs, {n_nodes:,} addresses, {time.time() - t0:.0f}s")

    # --- attribution and limits (required) -----------------------------------------------------
    per_limit = {cap: lp.at_limit(o_ids, s_ids, n_nodes, codes, cap) for cap in lp.LIMITS}
    ls_result = {"candidates": pc["candidates"], "pairs": pc["pairs"], "records": pc["records"],
                 "receipts": pc["receipts"], "limits": sorted(per_limit), "window": pc["window"],
                 "at_limit": {str(k): v for k, v in per_limit.items()}}
    v = lp.validate(ls_result, art["approval_attribution"], of_record=True)
    for name, ok in v["checks"].items():
        checks.true(f"limit_sensitivity.validate: {name}", ok)
    a = art["approval_attribution"]
    checks.equal("attribution: candidates", pc["candidates"], a["candidates"])
    checks.equal("attribution: pair classes", pc["pairs"], a["pairs"])
    checks.equal("attribution: addresses (n_nodes)", n_nodes, a["candidates"]["addresses"])
    checks.equal("attribution: pairs without a positive registry record",
                 {c: int((codes[need_idx] == aa.PAIR_CODE[c]).sum()) for c in aa.PAIR_CLASSES},
                 a["pairs_without_a_positive_registry_record"])
    checks.equal("attribution: verdict at the limit of ten", per_limit[lp.RECORD_LIMIT]["verdict"],
                 a["verdict"])
    used["approval_attribution"] = paths["approval_attribution"]
    ls = art["limit_sensitivity"]
    checks.equal("limits: pairs", pc["pairs"], ls["pairs"])
    checks.equal("limits: candidates", pc["candidates"], ls["candidates"])
    checks.equal("limits: every limit", ls_result["at_limit"], ls["at_limit"])
    checks.equal("limits: across limits", lp.across(per_limit), ls["across_limits"])
    used["limit_sensitivity"] = paths["limit_sensitivity"]

    columns: dict[str, list] = {
        "registry_positive": ["1" if x else "0" for x in has_a.tolist()],
        "record_forms": [str(int(x)) for x in masks.tolist()],
        "class": [aa.PAIR_CLASSES[int(x)] for x in codes.tolist()],
    }

    # --- self-authorization arms (record forms) ------------------------------------------------
    if "self_authorization" in art:
        s = art["self_authorization"]
        arms = {}
        for name, bits in sa.ARMS.items():
            sel = (masks & bits) != 0
            arms[name] = sa.heuristic(o_ids[sel], s_ids[sel], n_nodes)
        cmp_ = {name: sa.compare(arms[x], arms[y], n_nodes) for name, (x, y) in sa.COMPARISONS.items()}
        checks.equal("self_authorization: arms", {k: x["summary"] for k, x in arms.items()}, s["arms"])
        checks.equal("self_authorization: comparisons", cmp_, s["comparisons"])
        checks.equal("self_authorization: candidate forms", sa.form_breakdown(masks),
                     s["forms"]["candidate_pairs"])
        checks.equal("self_authorization: candidate pairs and addresses", [m, n_nodes],
                     [s["funnel"]["candidate_pairs"], s["funnel"]["candidate_addresses"]])
        checks.equal("self_authorization: verdict",
                     sa.verdict(cmp_[sa.UPPER_BOUND]["reading"], cmp_[sa.LOWER_BOUND]["reading"]),
                     s["verdict"])
        used["self_authorization"] = paths["self_authorization"]

    # --- E8 ------------------------------------------------------------------------------------
    primary = None
    if "undecided_pairs" in art:
        tokens, prov = (listed_fn or (lambda: up.listed_tokens(Path(up.TOKEN_LIST), chain)))()
        res, variants, r1, r3 = e8_columns(chain, pc, rows, need_idx, receipts, cache_dir, tokens,
                                           prov, art.get("approval_attribution"), checks)
        e = art["undecided_pairs"]
        for key in ("window", "candidates", "records", "pairs", "raw_arm", "F1", "resolution",
                    "sensitivity_r2", "loss_at_the_limit_of_ten", "loss_at_each_limit",
                    "readings", "undecided_in_the_raw_output_after_r1_r3", "degree_limit", "limits"):
            checks.equal(f"undecided_pairs: {key}", res[key], e[key])
        primary = variants["primary"]
        for name, c in variants.items():
            columns[f"e8_{name}"] = [aa.PAIR_CLASSES[int(x)] for x in c.tolist()]
        columns["e8_r1"] = ["1" if x else "0" for x in r1.tolist()]
        columns["e8_r3"] = ["1" if x else "0" for x in r3.tolist()]
        used["undecided_pairs"] = paths["undecided_pairs"]
    else:
        for c in ("e8_primary", "e8_r1_only", "e8_listed", "e8_r1", "e8_r3"):
            left_out[c] = "no artefact of record of undecided_pairs.py (E8) for this chain"

    # --- W1 ------------------------------------------------------------------------------------
    if primary is not None and "evidence_kinds" in art:
        spent = w1_column(o_ids, s_ids, n_nodes, codes, primary, rows, need_idx,
                          art["evidence_kinds"], checks)
        columns["w1_allowance_spent_only"] = ["1" if x else "0" for x in spent.tolist()]
        used["evidence_kinds"] = paths["evidence_kinds"]
    else:
        left_out["w1_allowance_spent_only"] = ("needs the E8 classes and the artefact of record of "
                                               "evidence_kinds.py, which this chain does not have")

    # --- E11 -----------------------------------------------------------------------------------
    if with_e11 and "defence_baselines" in art:
        keep = e11_columns(chain, jobs, rows, o_ids, s_ids, n_nodes, codes, has_a, need_idx,
                           cache_dir, art["defence_baselines"], checks)
        for f in E11_FILTERS:
            columns[f"e11_{f}"] = ["1" if x else "0" for x in keep[f].tolist()]
        used["defence_baselines"] = paths["defence_baselines"]
    else:
        reason = ("left out on request (--no-e11)" if not with_e11 else
                  "no artefact of record of defence_baselines.py (E11) for this chain")
        for f in E11_FILTERS:
            left_out[f"e11_{f}"] = reason

    # --- special addresses ---------------------------------------------------------------------
    low = np.array([int.from_bytes(nodes[i].tobytes(), "big") < spa.SPECIAL_BELOW
                    for i in range(n_nodes)], dtype=bool)
    columns["owner_below_0x10000"] = ["1" if x else "0" for x in low[o_ids].tolist()]
    columns["spender_below_0x10000"] = ["1" if x else "0" for x in low[s_ids].tolist()]
    if primary is not None and "special_accounts" in art:
        special_check(o_ids, s_ids, n_nodes, nodes, codes, primary, low, art["special_accounts"],
                      checks)
        used["special_accounts"] = paths["special_accounts"]

    # --- forged senders (needs the Transfer corpus) --------------------------------------------
    if transfers_dir is not None and "forged_senders" in art:
        fcls, frel = fs_columns(chain, o_ids, s_ids, n_nodes, codes, rows, need_idx,
                                token_results_dir, Path(transfers_dir), workers,
                                art["forged_senders"], checks)
        columns["fs_class"], columns["fs_related"] = fcls, frel
        used["forged_senders"] = paths["forged_senders"]
    else:
        reason = ("needs a scan of the whole Transfer corpus (pass --transfers-dir)"
                  if transfers_dir is None else
                  "no artefact of record of forged_senders.py for this chain")
        left_out["fs_class"] = left_out["fs_related"] = reason

    checks.raise_if_failed(chain)
    counts = {"pairs": int(m), "n_nodes": int(n_nodes),
              "pairs_by_class": pc["pairs"],
              "by_column": {name: dict(sorted(Counter(vals).items()))
                            for name, vals in columns.items() if name != "record_forms"}}
    return {"chain": chain, "labels": labels, "window": pc["window"]["blocks"],
            "nodes": ["0x" + nodes[i].tobytes().hex() for i in range(n_nodes)],
            "o_ids": o_ids, "s_ids": s_ids, "columns": columns, "artefacts": used,
            "checks": checks.items, "counts": counts, "left_out": left_out,
            "seconds": round(time.time() - t0, 1),
            # for the offline analyses of `pair_frame.py`; never written by `write_release`
            "rows": rows, "need_idx": need_idx, "node_matrix": nodes}


def e8_columns(chain, pc, rows, need_idx, receipts, cache_dir, tokens, prov, aa_artefact, checks):
    """E8 by `undecided_pairs.run`, with its `build` step replaced by the pairs already rebuilt
    (the same steps), bodies and state calls from the caches. Returns (result of the run, the
    three class variants, pair flags R1 and R3)."""
    b = {"o_ids": pc["o_ids"], "s_ids": pc["s_ids"], "n_nodes": pc["n_nodes"], "codes": pc["codes"],
         "rows": rows, "need_idx": need_idx, "receipts": receipts, "window": pc["window"],
         "labels": pc["labels"],
         "candidates": {k: pc["candidates"][k] for k in
                        ("pairs", "addresses", "with_a_positive_registry_record", "without")},
         "records": pc["records"], "receipt_stats": pc["receipts"]}

    def bodies_fn(hashes, expected):
        have, st = up.fetch_transactions(hashes, [], refuse_network, expected,
                                         cache_dir / "transactions" / f"{chain}.jsonl",
                                         offline=True, **QUIET)
        st["audit"] = {"checked": 0, "note": "offline"}
        return have, st

    def calls_fn(points):
        return up.fetch_calls(points, [], refuse_network, db.CANARY.get(chain),
                              cache_dir / "calls" / f"{chain}.jsonl", offline=True, **QUIET)

    with replaced(up, "build", lambda *_a, **_k: b):
        res = up.run(chain, Path("."), Path("."), None, None, bodies_fn, calls_fn, None,
                     list(tokens), prov, **QUIET)
    checks.true("E8: every transaction body in the cache", res["transactions"]["missing"] == 0)
    checks.true("E8: every state call in the cache", res["state_calls"]["missing"] == 0)
    v = up.validate(res, aa_artefact, False, up.design_sha256())
    for name, ok in v["checks"].items():
        if name not in ("design_unchanged", "transaction_audit_checked_something"):
            checks.true(f"undecided_pairs.validate: {name}", ok)
    codes, m = pc["codes"], len(pc["codes"])
    variants = {"primary": up.classes_after(m, codes, rows, need_idx),
                "r1_only": up.classes_after(m, codes, rows, need_idx, use_r3=False),
                "listed": up.classes_after(m, codes, rows, need_idx, listed=set(tokens))}
    for name, c in variants.items():
        checks.equal(f"E8: {name} classes as the run gave them", up.class_counts(c), res["pairs"][name])
    r1, r3 = np.zeros(m, bool), np.zeros(m, bool)
    for r in rows:
        if r["r1"]:
            r1[need_idx[r["pair"]]] = True
        if r["r3"]:
            r3[need_idx[r["pair"]]] = True
    return res, variants, r1, r3


def w1_column(o_ids, s_ids, n_nodes, codes, primary, rows, need_idx, art, checks) -> np.ndarray:
    """Pairs that rest only on allowance_spent under the E8 classes, checked against the
    evidence_kinds artefact (its W1 block and classes)."""
    evidence = ek.pair_evidence(rows)
    spent = ek.spent_only_mask(evidence, need_idx, primary)
    restricted = primary == OC
    raw = sa.heuristic(o_ids, s_ids, n_nodes)
    arm_record = sa.heuristic(o_ids[restricted], s_ids[restricted], n_nodes)
    minus = restricted & ~spent
    arm_minus = sa.heuristic(o_ids[minus], s_ids[minus], n_nodes)
    mine = {"pairs_with_an_allowance_spent_record": sum(1 for k in evidence.values()
                                                         if aa.ALLOWANCE_SPENT in k),
            "pairs_resting_only_on_allowance_spent": int(spent.sum()),
            "of_which_in_the_raw_output": ek.in_output(o_ids, s_ids, n_nodes, spent, raw),
            "of_which_in_the_restricted_output": ek.in_output(o_ids, s_ids, n_nodes, spent, arm_record),
            "record_vs_without_allowance_spent": sa.compare(arm_record, arm_minus, n_nodes)}
    for k, val in mine.items():
        checks.equal(f"evidence_kinds: W1.{k}", val, art["W1"][k])
    checks.equal("evidence_kinds: classes", {"old": up.class_counts(codes),
                                             "primary": up.class_counts(primary)}, art["classes"])
    return spent


def e11_columns(chain, jobs, rows, o_ids, s_ids, n_nodes, codes, has_a, need_idx, cache_dir,
                art, checks) -> dict:
    """Which pairs each E11 filter admits, with the functions of `defence_baselines.py` and the
    state cache, checked against its artefact (arms, comparisons, filter counts, record
    verdicts). The glue between those functions follows `defence_baselines.run`."""
    m = len(codes)
    values = db.collect_values(jobs, {(r["tx"], r["log_index"]) for r in rows})
    without_value = 0
    for r in rows:
        r["value"] = values.get((r["tx"], r["log_index"]))
        if r["value"] is None:
            without_value += 1
            r["value"] = -1
    checks.true("E11: every record has a value", without_value == 0)
    points = db.state_points(rows)
    states, st = db.fetch_states(points, [], refuse_network, db.CANARY.get(chain),
                                 cache_dir / "state" / f"{chain}.jsonl", offline=True, **QUIET)
    checks.true("E11: every state point in the cache", st["missing"] == 0)
    judged = db.judge_rows(rows, states)
    checks.equal("defence_baselines: record_verdicts", judged, art["record_verdicts"])
    forged, owner_caused = codes == FG, codes == OC
    keep = {"raw": np.ones(m, dtype=bool), "owner_caused": owner_caused, "no_forged": ~forged}
    keep.update(db.survivors(m, has_a, need_idx, rows))
    arms = {name: sa.heuristic(o_ids[k], s_ids[k], n_nodes) for name, k in keep.items()}
    pid = o_ids.astype(np.int64) * n_nodes + s_ids

    def kept_set(name):
        x = arms[name]
        return set((x["ko"] * np.int64(n_nodes) + x["ks"]).tolist())
    raw_kept = kept_set("raw")
    forged_pids = set(pid[forged].tolist())
    oc_in_raw = raw_kept & set(pid[owner_caused].tolist())
    comparisons, filters = {}, {}
    for f in db.FILTERS:
        comparisons[f] = {ref: sa.compare(arms[f], arms[ref], n_nodes) for ref in db.REFERENCES + ("raw",)}
        ks = kept_set(f)
        filters[f] = {
            "candidate_pairs_kept_by_class": db.classes_of(keep[f], codes),
            "forged_pairs_kept": int((keep[f] & forged).sum()),
            "forged_pairs_in_its_output": len(ks & forged_pids),
            "owner_caused_pairs_removed": int((~keep[f] & owner_caused).sum()),
            "owner_caused_pairs_of_the_raw_output_missing_from_its_output": len(oc_in_raw - ks),
            "admits_forged_pairs": bool((keep[f] & forged).any()),
            "against_the_rule": db.READINGS["against_the_rule"].get(
                comparisons[f]["owner_caused"]["reading"], comparisons[f]["owner_caused"]["reading"]),
        }
    checks.equal("defence_baselines: arms", {k: x["summary"] for k, x in arms.items()}, art["arms"])
    checks.equal("defence_baselines: comparisons", comparisons, art["comparisons"])
    checks.equal("defence_baselines: filters", filters, art["filters"])
    checks.equal("defence_baselines: pairs", {c: int((codes == aa.PAIR_CODE[c]).sum())
                                              for c in aa.PAIR_CLASSES}, art["pairs"])
    checks.true("defence_baselines: strict equals registry_positive",
                np.array_equal(keep["strict"], has_a))
    return keep


def special_check(o_ids, s_ids, n_nodes, nodes, codes, primary, low, art, checks) -> None:
    """The counts of `special_accounts.py` from the flags, with its functions, against its
    artefact; also that the flagged addresses are those the artefact found among the candidates
    (an internal check; no address is written)."""
    special = np.flatnonzero(low)
    m = len(codes)
    masks = {"raw": np.ones(m, bool), "no_forged": codes != FG, "owner_caused": codes == OC,
             "no_forged_e8": primary != FG, "owner_caused_e8": primary == OC}
    touching = (np.isin(o_ids, special) | np.isin(s_ids, special)) if len(special) else np.zeros(m, bool)
    for name, mask in masks.items():
        checks.equal(f"special_accounts: {name} candidate pairs touching",
                     int((touching & mask).sum()), art["arms"][name]["candidate_pairs_touching"])
        checks.equal(f"special_accounts: {name} degrees",
                     spa.degrees(o_ids, s_ids, mask, special), art["arms"][name]["degrees"])
        for lim in spa.LIMITS:
            arm = sa.heuristic(o_ids[mask], s_ids[mask], n_nodes, lim)
            checks.equal(f"special_accounts: {name} at L={lim}", spa.touch(arm, special),
                         art["arms"][name]["limits"][str(lim)])
    cmp_, changed = spa.comparisons_with_and_without(o_ids, s_ids, n_nodes, masks, touching)
    checks.equal("special_accounts: comparisons with and without", cmp_,
                 art["comparisons_with_and_without_them"])
    checks.equal("special_accounts: labels that change", changed, art["labels_that_change_without_them"])
    checks.equal("special_accounts: candidate pairs touching", int(touching.sum()),
                 art["candidate_pairs_touching"])
    found = sorted("0x" + nodes[i].tobytes().hex() for i in special.tolist())
    checks.equal("special_accounts: the flagged addresses are those found among the candidates",
                 found, sorted(art["of_which_among_the_candidate_accounts"]))


def fs_columns(chain, o_ids, s_ids, n_nodes, codes, rows, need_idx, token_results_dir,
               transfers_dir, workers, art, checks) -> tuple[list, list]:
    """Class and relation of each forged pair (`forged_senders.py`), from the records of the
    forged pairs (built as `forged_senders.forged_records` builds them) and one scan of the
    Transfer corpus. The groups of that script's description are recomputed with its functions
    and must equal its artefact."""
    forged = codes == FG
    outdeg = np.bincount(o_ids, minlength=n_nodes)
    indeg = np.bincount(s_ids, minlength=n_nodes)
    records = []
    for r in rows:
        i = int(need_idx[r["pair"]])
        if not forged[i]:
            continue
        wide = bool(indeg[s_ids[i]] > sa.DEGREE_CAP)
        records.append({"owner": r["owner"], "spender": r["spender"],
                        "sender": (r["sender"] or "").lower(), "token": r["token"],
                        "block": r["block"], "log_index": r["log_index"],
                        "kept": bool(not wide and outdeg[o_ids[i]] <= sa.DEGREE_CAP), "wide": wide,
                        "_pair": i})
    registry, _, _ = ep.load_token_sets(chain, token_results_dir)
    owners = {r["owner"] for r in records}
    senders = {r["spender"] for r in records}
    tr = fs.load_transfers(transfers_dir, registry, owners, senders, workers)
    idx = fs.build_indices(tr, {a[2:] for a in owners}, {a[2:] for a in senders},
                           {r["block"] for r in records})
    evidence = [fs.describe_record(r, idx) for r in records]

    def group(keep):
        sel = [i for i, r in enumerate(records) if keep(r)]
        return fs.summarise([records[i] for i in sel], [evidence[i] for i in sel], idx["direct"])
    description = {"all_forged_pairs": group(lambda r: True),
                   "in_the_raw_output": group(lambda r: r["kept"]),
                   "sender_within_the_limit": group(lambda r: not r["wide"]),
                   "sender_over_the_limit": group(lambda r: r["wide"])}
    checks.equal("forged_senders: description", description, art["description"])
    pairs = {(r["owner"], r["spender"]) for r in records}
    checks.equal("forged_senders: forged pairs", len(pairs), art["forged"]["forged_pairs"])
    # per pair: the class rule of forged_senders.summarise (CLASS_RULE["pair"])
    poison: dict[int, bool] = {}
    for r, e in zip(records, evidence):
        poison[r["_pair"]] = poison.get(r["_pair"], False) or e["k_paid"] >= fs.K_MAIN
    direct = idx["direct"]
    cls = [""] * len(codes)
    rel = [""] * len(codes)
    by_pair_owner = {}
    for r in records:
        by_pair_owner[r["_pair"]] = (r["owner"][2:], r["spender"][2:])
    for i, (o, s) in by_pair_owner.items():
        related = (o, s) in direct or (s, o) in direct
        cls[i] = fs.POISONING if poison[i] else fs.RELATED if related else fs.OTHER
        rel[i] = "1" if related else "0"
    mine = Counter(cls[i] for i in by_pair_owner)
    checks.equal("forged_senders: pair classes from the column",
                 {c: mine.get(c, 0) for c in FS_CLASSES},
                 description["all_forged_pairs"]["pairs_by_class"])
    checks.true("forged_senders: every forged pair has a class",
                set(by_pair_owner) == set(np.flatnonzero(forged).tolist()))
    return cls, rel


# ================================================================================================
# Writing
# ================================================================================================
def output_stem(chain: str, labels: str) -> str:
    return f"pairs_{chain}" + ("" if labels == "dune" else f"_{labels}")


def render(rebuilt: dict, key: bytes) -> tuple[str, list[str]]:
    """The CSV text (header and rows sorted by owner and spender pseudonym) and the columns
    written. Raises ExportError on a pseudonym collision."""
    chain = rebuilt["chain"]
    pseudo = pseudonymise(key, chain, rebuilt["nodes"])
    o_ids, s_ids = rebuilt["o_ids"].tolist(), rebuilt["s_ids"].tolist()
    names = [c for c in COLUMNS if c in ("owner", "spender") or c in rebuilt["columns"]]
    extra = [c for c in rebuilt["columns"] if c not in COLUMNS]
    if extra:
        raise ExportError(f"columns without a definition: {extra}")
    cols = [rebuilt["columns"][c] for c in names[2:]]
    rows = []
    for i in range(len(o_ids)):
        rows.append((pseudo[o_ids[i]], pseudo[s_ids[i]], *(c[i] for c in cols)))
    rows.sort()
    for a, b in zip(rows, rows[1:]):
        if a[:2] == b[:2]:
            raise ExportError("two rows for one (owner, spender) pair")
    for r in rows:
        if any("," in x or "\n" in x or '"' in x for x in r):
            raise ExportError("a value would need quoting")
    text = ",".join(names) + "\n" + "".join(",".join(r) + "\n" for r in rows)
    return text, names


def write_release(rebuilt: dict, key: bytes, out_dir: Path, artefacts_sha256: dict | None = None
                  ) -> tuple[Path, Path]:
    """Write pairs_<chain>.csv.gz and pairs_<chain>.json after the leak scan. Each file is
    written to a temporary name and renamed. Returns the two paths."""
    out_dir = Path(out_dir)
    chain, labels = rebuilt["chain"], rebuilt["labels"]
    text, names = render(rebuilt, key)
    addresses_hex = {a[2:] for a in rebuilt["nodes"]}
    assert_no_leak(text, addresses_hex)
    data = gzip.compress(text.encode("ascii"), compresslevel=9, mtime=0)
    if gzip.decompress(data).decode("ascii") != text:
        raise ExportError("the compressed list does not read back to its text")
    digest = hashlib.sha256(data).hexdigest()
    stem = output_stem(chain, labels)
    shas = artefacts_sha256 or {k: sha256_file(p) for k, p in rebuilt["artefacts"].items()}
    meta = {
        "chain": chain, "labels": labels, "window": rebuilt["window"],
        "file": stem + ".csv.gz", "sha256": digest, "rows": rebuilt["counts"]["pairs"],
        "n_nodes": rebuilt["counts"]["n_nodes"],
        "n_nodes_definition": "distinct addresses among the candidate pairs, as the artefacts "
                              "count them (candidates.addresses)",
        "degree_limit": sa.DEGREE_CAP, "limits": list(lp.LIMITS),
        "pseudonym": {"rule": PSEUDONYM_RULE, "key_id": key_id(key), "key_id_rule": KEY_ID_RULE},
        "order": "rows sorted by owner pseudonym, then spender pseudonym",
        "columns": [{"name": c, "definition": COLUMNS[c], "source": COLUMN_SOURCE[c]} for c in names],
        "columns_left_out": rebuilt["left_out"],
        "counts": rebuilt["counts"],
        "artefacts_of_record": {k: {"file": Path(p).name, "sha256": shas[k]}
                                for k, p in sorted(rebuilt["artefacts"].items())},
        "checks_before_writing": {"passed": sum(rebuilt["checks"].values()),
                                  "names": sorted(rebuilt["checks"])},
        "not_in_the_lists": "records, receipts, transaction senders, tokens, blocks and permits "
                            "(record-level); addresses",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    meta_text = json.dumps(meta, indent=2) + "\n"
    assert_no_leak(meta_text, addresses_hex)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path, json_path = out_dir / (stem + ".csv.gz"), out_dir / (stem + ".json")
    for path, payload in ((csv_path, data), (json_path, meta_text.encode("ascii"))):
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_bytes(payload)
        os.replace(tmp, path)
    return csv_path, json_path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--token-results-dir", default=str(REPO / "results"),
                    help="the registry and impersonator lists (as --results-dir of the scripts)")
    ap.add_argument("--artefacts-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--cache-dir", default=str(HERE.parent / "data"))
    ap.add_argument("--key", default=str(DEFAULT_KEY))
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT))
    ap.add_argument("--no-e11", action="store_true",
                    help="leave out the E11 columns (saves one pass over the Approval window)")
    ap.add_argument("--transfers-dir", default=None,
                    help="Transfer corpus root (data/raw/hypersync); attaches the sender classes "
                         "of forged pairs at the cost of a scan of the chain's whole corpus")
    ap.add_argument("--min-coverage", type=float, default=sa.DEFAULT_MIN_COVERAGE)
    a = ap.parse_args(argv)
    forbid_network()
    key = load_or_create_key(Path(a.key))

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    transfers = Path(a.transfers_dir) / a.chain if a.transfers_dir else None
    rebuilt = rebuild(a.chain, Path(a.approvals_dir) / a.chain, Path(a.token_results_dir),
                      Path(a.artefacts_dir), Path(a.cache_dir), status_fn, a.labels, a.workers,
                      a.min_coverage, transfers_dir=transfers, with_e11=not a.no_e11)
    csv_path, json_path = write_release(rebuilt, key, Path(a.out_dir))
    print(f"{a.chain}: {rebuilt['counts']['pairs']:,} pairs, {rebuilt['counts']['n_nodes']:,} "
          f"addresses, {len(rebuilt['checks'])} checks passed, columns left out: "
          f"{sorted(rebuilt['left_out']) or 'none'} -> {csv_path}, {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
