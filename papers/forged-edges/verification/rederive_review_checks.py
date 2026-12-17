#!/usr/bin/env python3
"""Independent recount of parts 2 to 6 of E14 (`docs/EXPERIMENT_REVIEW_CHECKS.md`, sections 5 to 8).

Purpose
    Recount, from the frame of one chain and the design alone, the quantities of sections 5
    (variants of the restricted arm), 6 (account abstraction, offline counts only), 7 (degree limit
    applied again) and 8 (public labels). Section 4 (agreement, Holm) is not recounted. The
    heuristic, the comparison rule, the arms and the evidence are written again here; nothing is
    imported from `scripts/`. Only the standard library, numpy and scipy are used.

Definitions used (from the design and the specification of the recount)
    Heuristic: over the candidate pairs (owner, spender) of an arm, a pair is kept if the owner's
    out-degree and the spender's in-degree over ALL candidate pairs of the arm are both at most
    L = 10. Entities are the undirected connected components of the kept pairs; addresses are the
    nodes in some kept pair.
    Comparison of outputs A and B: pairs share = |A xor B| / |A union B| over kept pairs; addresses
    share likewise over member nodes; entities share = (eA + eB - 2 I) / (eA + eB - I), I = number
    of entities with exactly the same member set in both. Reading "moves" if any share >= 0.01,
    "barely" if all three < 0.001, "small" otherwise. An empty denominator gives a share of 0.
    Arms: raw (every candidate pair); no_forged (`class` != "forged"); owner_caused (`class` ==
    "owner_caused"); with the E8 columns: no_forged_primary (`e8_primary` != "forged"), E
    (`e8_primary` == "owner_caused") and E_minus (`e8_primary` == "owner_caused" and
    `w1_allowance_spent_only` != "1").
    Evidence per record (frame rows): E_sent if the record class is "owner_sent", E_sig if r1,
    E_code if r3; E_pos if the pair's `registry_positive` is "1". The evidence form of E_minus is
    E_pos or any E_sent or any E_sig or any E_code; the recount checks that it equals the frame's
    E_minus and reports the check. Variants (subsets of the evidence form):
      V_sent_registry  E_sent counts only on records with registry True;
      V_sig_registry   E_sig counts only on records with registry True and zero False;
      V_no_code        E_code never counts.
    Forged records: rows whose candidate pair has `class` == "forged".

Inputs
    The frame pickle of the chain (dict with nodes, o_ids, s_ids, n_nodes, columns, rows, need_idx),
    loaded with the standard pickle module; `data/transactions/<chain>.jsonl` (read only); the two
    label files with their `SOURCE.json` (SHA-256 pinned). The designator lookup of section 6 needs
    the network and is NOT done; the accounts it would ask about are counted.

Outputs
    A JSON report with every count, the frame's SHA-256 (and whether it equals the sidecar
    `<frame>.json` when present), the SHA-256 of this file and of the label files.

Failure modes (all raise, nothing is skipped silently)
    A frame key missing or of the wrong length; duplicate candidate pairs; a row whose owner or
    spender is not the owner or spender of its candidate pair; a flag that is not a boolean; only
    one of the two E8 columns present; a transaction body whose `from` differs from the record's
    sender (case-insensitive) or a record without a sender whose body exists; conflicting duplicate
    bodies in the transaction cache; a label file whose SHA-256 differs from its SOURCE.json.
    Exit status 1 if the evidence form of E_minus differs from the frame's E_minus (the report is
    still written, with that status).

Usage
    python -I verification/rederive_review_checks.py <chain> --out verification/rederive_review_checks_<chain>.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import pickle
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components

LIMIT = 10
MOVES_AT = 0.01
BARELY_BELOW = 0.001
LABEL_READING_MIN_PAIRS = 30
DESIGNATOR_CODE_SIZE = 23
DESIGNATOR_PREFIX = "0xef0100"
ENTRY_POINTS = {
    "v0.6": "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789",
    "v0.7": "0x0000000071727de22e5e9d8baf0edac6f37da032",
    "v0.8": "0x4337084d9e255ff0702461cf8895ce9e3b5ff108",
}
DEFAULT_FRAMES_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/frames")
FRAME_FILES = {"arbitrum-one": "arbitrum-one_e11.pkl", "optimism": "optimism_e11.pkl",
               "base": "base.pkl"}
PAPER_ROOT = Path(__file__).resolve().parent.parent
ETH_LABELS = Path("data/labels/eth-labels")
ARB_LABELS = Path("data/labels/etherscan-labels")
ARB_LABEL_FILE = "arbiscan_combinedAccountLabels.json"
FRAME_KEYS = ("nodes", "o_ids", "s_ids", "n_nodes", "columns", "rows", "need_idx")
ROW_KEYS = ("pair", "owner", "spender", "token", "registry", "zero", "tx", "class", "sender",
            "r1", "r3")


class RecountError(RuntimeError):
    """An input violates an assumption of the recount."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- heuristic, comparison

@dataclass(frozen=True)
class Output:
    """Output of the heuristic on one arm.

    keys: sorted int64 codes o * n + s of the kept pairs; o, s: kept pairs in that order;
    members: sorted node ids in some kept pair; comp: compact entity label (0..entities-1) of each
    member, aligned with `members`.
    """
    n: int
    keys: np.ndarray
    o: np.ndarray
    s: np.ndarray
    members: np.ndarray
    comp: np.ndarray
    entities: int

    def summary(self) -> dict:
        return {"pairs_kept": int(self.keys.size), "addresses": int(self.members.size),
                "entities": int(self.entities)}


def pair_codes(o: np.ndarray, s: np.ndarray, n: int) -> np.ndarray:
    if n > 0 and n > int(np.sqrt(np.iinfo(np.int64).max)) - 1:
        raise RecountError(f"n_nodes {n} too large for int64 pair codes")
    return np.asarray(o, np.int64) * np.int64(n) + np.asarray(s, np.int64)


def heuristic(o, s, n: int, limit: int = LIMIT) -> Output:
    """Degree limit over all candidate pairs of the arm, then undirected components of kept pairs.

    O(P + n) time and memory for P candidate pairs. Raises on duplicate pairs or ids out of range.
    """
    o = np.asarray(o, np.int64)
    s = np.asarray(s, np.int64)
    if o.shape != s.shape or o.ndim != 1:
        raise RecountError("owner and spender arrays differ in shape")
    if o.size and (o.min() < 0 or s.min() < 0 or o.max() >= n or s.max() >= n):
        raise RecountError("node id out of range")
    codes = pair_codes(o, s, n)
    if np.unique(codes).size != codes.size:
        raise RecountError("duplicate candidate pairs in an arm")
    out_deg = np.bincount(o, minlength=n)
    in_deg = np.bincount(s, minlength=n)
    keep = (out_deg[o] <= limit) & (in_deg[s] <= limit)
    ko, ks = o[keep], s[keep]
    order = np.argsort(pair_codes(ko, ks, n), kind="stable")
    ko, ks = ko[order], ks[order]
    keys = pair_codes(ko, ks, n)
    members = np.unique(np.concatenate([ko, ks]))
    if members.size == 0:
        empty = np.zeros(0, np.int64)
        return Output(n, keys, ko, ks, empty, empty, 0)
    # components on the member nodes only (relabelled 0..m-1)
    lo = np.searchsorted(members, ko)
    ls = np.searchsorted(members, ks)
    m = members.size
    g = coo_matrix((np.ones(lo.size, np.int8), (lo, ls)), shape=(m, m)).tocsr()
    k, lab = connected_components(g, directed=False)
    _, comp = np.unique(lab, return_inverse=True)
    return Output(n, keys, ko, ks, members, comp.astype(np.int64), int(k))


def _sym_share(a: np.ndarray, b: np.ndarray) -> float:
    union = np.union1d(a, b).size
    if union == 0:
        return 0.0
    inter = np.intersect1d(a, b, assume_unique=True).size
    return (union - inter) / union


def identical_entities(a: Output, b: Output) -> int:
    """Number of entities of `a` whose member set is exactly an entity of `b`."""
    if a.entities == 0 or b.entities == 0:
        return 0
    pos = np.searchsorted(b.members, a.members)
    pos_c = np.minimum(pos, b.members.size - 1)
    in_b = b.members[pos_c] == a.members
    blab = np.where(in_b, b.comp[pos_c], -1)
    size_a = np.bincount(a.comp, minlength=a.entities)
    size_b = np.bincount(b.comp, minlength=b.entities)
    missing = np.bincount(a.comp, weights=(~in_b).astype(np.int64), minlength=a.entities)
    lo = np.full(a.entities, np.iinfo(np.int64).max)
    hi = np.full(a.entities, -2, np.int64)
    np.minimum.at(lo, a.comp, blab)
    np.maximum.at(hi, a.comp, blab)
    ok = (missing == 0) & (lo == hi) & (lo >= 0)
    ok_idx = np.flatnonzero(ok)
    ok_idx = ok_idx[size_b[lo[ok_idx]] == size_a[ok_idx]]
    return int(ok_idx.size)


def reading(shares: dict) -> str:
    vals = list(shares.values())
    if any(v >= MOVES_AT for v in vals):
        return "moves"
    if all(v < BARELY_BELOW for v in vals):
        return "barely"
    return "small"


def compare(a: Output, b: Output) -> dict:
    if a.n != b.n:
        raise RecountError("outputs over different node sets")
    i = identical_entities(a, b)
    den = a.entities + b.entities - i
    shares = {
        "pairs": _sym_share(a.keys, b.keys),
        "addresses": _sym_share(a.members, b.members),
        "entities": 0.0 if den == 0 else (a.entities + b.entities - 2 * i) / den,
    }
    return {"shares": shares, "reading": reading(shares), "identical_entities": i}


def idempotence(out: Output, limit: int = LIMIT) -> dict:
    again = heuristic(out.o, out.s, out.n, limit)
    same_pairs = np.array_equal(again.keys, out.keys)
    i = identical_entities(again, out)
    same_ent = (i == again.entities == out.entities)
    return {"idempotent": bool(same_pairs and same_ent),
            "pairs_lost": int(np.setdiff1d(out.keys, again.keys).size),
            "entities_changed": int(out.entities - i)}


# --------------------------------------------------------------------------------------- frame

def _as_bool(v, what: str) -> bool:
    if isinstance(v, (bool, np.bool_)):
        return bool(v)
    if isinstance(v, (int, np.integer)) and int(v) in (0, 1):
        return bool(v)
    raise RecountError(f"{what} is not a boolean: {v!r}")


def _addr_matches(row_value, node_id: int, nodes) -> bool:
    if isinstance(row_value, (int, np.integer)) and not isinstance(row_value, (bool, np.bool_)):
        return int(row_value) == node_id
    if isinstance(row_value, str):
        return row_value.lower() == str(nodes[node_id]).lower()
    raise RecountError(f"row address of unexpected type: {row_value!r}")


@dataclass
class Frame:
    nodes: list
    n: int
    o: np.ndarray
    s: np.ndarray
    cols: dict
    has_e8: bool
    # per record
    cand: np.ndarray
    rec_class: np.ndarray
    registry: np.ndarray
    zero: np.ndarray
    r1: np.ndarray
    r3: np.ndarray
    rows: list
    rows_on_registry_positive_pairs: int


def build_frame(raw: dict) -> Frame:
    """Validate the frame dict and convert its rows to arrays. Raises RecountError."""
    for k in FRAME_KEYS:
        if k not in raw:
            raise RecountError(f"frame key missing: {k}")
    nodes = list(raw["nodes"])
    n = int(raw["n_nodes"])
    if n != len(nodes):
        raise RecountError("n_nodes differs from len(nodes)")
    o = np.asarray(raw["o_ids"], np.int64)
    s = np.asarray(raw["s_ids"], np.int64)
    p = o.size
    if s.size != p:
        raise RecountError("o_ids and s_ids differ in length")
    codes = pair_codes(o, s, n)
    if np.unique(codes).size != p:
        raise RecountError("duplicate candidate pairs in the frame")
    cols = {}
    for name, col in raw["columns"].items():
        arr = np.asarray(col, dtype=object)
        if arr.size != p:
            raise RecountError(f"column {name} has {arr.size} entries, not {p}")
        cols[name] = arr.astype(str)
    for name in ("registry_positive", "class"):
        if name not in cols:
            raise RecountError(f"column missing: {name}")
    e8 = [c in cols for c in ("e8_primary", "w1_allowance_spent_only")]
    if any(e8) and not all(e8):
        raise RecountError("only one of e8_primary and w1_allowance_spent_only is present")
    need_idx = np.asarray(raw["need_idx"], np.int64)
    rows = list(raw["rows"])
    cand = np.empty(len(rows), np.int64)
    rec_class = np.empty(len(rows), dtype=object)
    reg = np.empty(len(rows), bool)
    zero = np.empty(len(rows), bool)
    r1 = np.empty(len(rows), bool)
    r3 = np.empty(len(rows), bool)
    for i, r in enumerate(rows):
        for k in ROW_KEYS:
            if k not in r:
                raise RecountError(f"row {i} lacks key {k}")
        pi = int(r["pair"])
        if pi < 0 or pi >= need_idx.size:
            raise RecountError(f"row {i}: pair index {pi} outside need_idx")
        c = int(need_idx[pi])
        if c < 0 or c >= p:
            raise RecountError(f"row {i}: candidate index {c} out of range")
        if not _addr_matches(r["owner"], int(o[c]), nodes):
            raise RecountError(f"row {i}: owner differs from its candidate pair")
        if not _addr_matches(r["spender"], int(s[c]), nodes):
            raise RecountError(f"row {i}: spender differs from its candidate pair")
        cand[i] = c
        rec_class[i] = str(r["class"])
        reg[i] = _as_bool(r["registry"], f"row {i} registry")
        zero[i] = _as_bool(r["zero"], f"row {i} zero")
        if all(e8):
            r1[i] = _as_bool(r["r1"], f"row {i} r1")
            r3[i] = _as_bool(r["r3"], f"row {i} r3")
        else:
            # 2026-12-05, after the first run on Base: a frame without the E8 columns (Base) has
            # no permit or code flags, and its rows hold None there. They are not read (parts 2
            # to 4 need E8); any other value is still refused.
            for k in ("r1", "r3"):
                if r[k] is not None:
                    _as_bool(r[k], f"row {i} {k}")
            r1[i] = False
            r3[i] = False
    on_pos = int((cols["registry_positive"][cand] == "1").sum()) if len(rows) else 0
    return Frame(nodes, n, o, s, cols, all(e8), cand, rec_class.astype(str), reg, zero, r1, r3,
                 rows, on_pos)


def arm_masks(f: Frame) -> dict:
    cls = f.cols["class"]
    arms = {"raw": np.ones(f.o.size, bool), "no_forged": cls != "forged",
            "owner_caused": cls == "owner_caused"}
    if f.has_e8:
        prim = f.cols["e8_primary"]
        arms["no_forged_primary"] = prim != "forged"
        arms["E"] = prim == "owner_caused"
        arms["E_minus"] = (prim == "owner_caused") & (f.cols["w1_allowance_spent_only"] != "1")
    return arms


def _any_per_pair(f: Frame, rec_mask: np.ndarray) -> np.ndarray:
    out = np.zeros(f.o.size, bool)
    out[f.cand[rec_mask]] = True
    return out


def _count_per_pair(f: Frame, rec_mask: np.ndarray) -> np.ndarray:
    return np.bincount(f.cand[rec_mask], minlength=f.o.size)


def evidence(f: Frame, sent_rule: str = "all", sig_rule: str = "all", code: bool = True) -> np.ndarray:
    """E_pos or E_sent or E_sig or E_code per candidate pair, under the given record rules."""
    sent = f.rec_class == "owner_sent"
    if sent_rule == "registry":
        sent = sent & f.registry
    sig = f.r1.copy()
    if sig_rule == "registry_nonzero":
        sig = sig & f.registry & ~f.zero
    ev = f.cols["registry_positive"] == "1"
    ev = ev | _any_per_pair(f, sent) | _any_per_pair(f, sig)
    if code:
        ev = ev | _any_per_pair(f, f.r3)
    return ev


# ------------------------------------------------------------------------------------ sections

def section5(f: Frame, arms: dict, outs: dict) -> dict:
    em_frame = arms["E_minus"]
    em = evidence(f)
    check = {"pairs_evidence_form": int(em.sum()), "pairs_frame": int(em_frame.sum()),
             "only_in_evidence_form": int((em & ~em_frame).sum()),
             "only_in_frame": int((em_frame & ~em).sum())}
    check["equal"] = check["only_in_evidence_form"] == 0 and check["only_in_frame"] == 0
    em_out = outs["E_minus"]
    nfp_out = outs["no_forged_primary"]
    variants = {"V_sent_registry": evidence(f, sent_rule="registry"),
                "V_sig_registry": evidence(f, sig_rule="registry_nonzero"),
                "V_no_code": evidence(f, code=False)}
    res = {"e_minus_check": check,
           "E_minus_vs_no_forged_primary": compare(em_out, nfp_out),
           "variants": {}}
    vouts = {}
    for name, vm in variants.items():
        if (vm & ~em).any():
            raise RecountError(f"{name} is not a subset of the evidence form of E_minus")
        out = heuristic(f.o[vm], f.s[vm], f.n)
        vouts[name] = out
        dropped = em & ~vm
        dk = pair_codes(f.o[dropped], f.s[dropped], f.n)
        res["variants"][name] = {
            "pairs": int(vm.sum()),
            "pairs_dropped_from_E_minus": int(dropped.sum()),
            "dropped_kept_in_E_minus_output": int(np.isin(dk, em_out.keys).sum()),
            "output": out.summary(),
            "vs_E_minus": compare(out, em_out),
            "vs_no_forged_primary": compare(out, nfp_out),
        }

    pos = f.cols["registry_positive"] == "1"
    sent_rec = f.rec_class == "owner_sent"
    sent_reg = _any_per_pair(f, sent_rec & f.registry)
    sent_nonreg = _any_per_pair(f, sent_rec & ~f.registry)
    any_r1 = _any_per_pair(f, f.r1)
    any_r3 = _any_per_pair(f, f.r3)
    any_sent = sent_reg | sent_nonreg
    em_keys_kept = em_out.keys

    def kept(mask):
        return int(np.isin(pair_codes(f.o[mask], f.s[mask], f.n), em_keys_kept).sum())

    sent_only = em & ~pos & sent_nonreg & ~sent_reg & ~any_r1 & ~any_r3
    res["sent_nonregistry_only"] = {"pairs": int(sent_only.sum()),
                                    "kept_in_E_minus_output": kept(sent_only)}
    sig_only = em & ~pos & any_r1 & ~any_sent & ~any_r3
    n_sig = _count_per_pair(f, f.r1)
    n_nonreg = _count_per_pair(f, f.r1 & ~f.registry)
    n_reg_nonzero = _count_per_pair(f, f.r1 & f.registry & ~f.zero)
    n_reg_zero = _count_per_pair(f, f.r1 & f.registry & f.zero)
    split = {
        "other_token_only": sig_only & (n_nonreg == n_sig),
        "registry_nonzero": sig_only & (n_reg_nonzero > 0),
        "registry_zero_only": sig_only & (n_reg_zero == n_sig),
    }
    split["mixed"] = sig_only & ~split["other_token_only"] & ~split["registry_nonzero"] \
        & ~split["registry_zero_only"]
    total = sum(int(m.sum()) for m in split.values())
    if total != int(sig_only.sum()):
        raise RecountError("the split of the E_sig-only pairs is not a partition")
    res["sig_only"] = {"pairs": int(sig_only.sum()), "kept_in_E_minus_output": kept(sig_only),
                       "split": {k: {"pairs": int(m.sum()), "kept_in_E_minus_output": kept(m)}
                                 for k, m in split.items()}}
    return res, vouts


def load_bodies(path: Path, wanted: set) -> tuple[dict, int]:
    """Bodies of the wanted transactions (lower-case hash -> (from, to, type)); duplicates checked."""
    bodies = {}
    dup = 0
    with open(path, "r", encoding="utf-8") as fh:
        for ln, line in enumerate(fh, 1):
            if not line.strip():
                continue
            d = json.loads(line)
            h = str(d["tx"]).lower()
            if h not in wanted:
                continue
            body = (None if d.get("from") is None else str(d["from"]).lower(),
                    None if d.get("to") is None else str(d["to"]).lower(),
                    d.get("type"))
            if h in bodies:
                if bodies[h] != body:
                    raise RecountError(f"conflicting bodies for {h} (line {ln})")
                dup += 1
                continue
            bodies[h] = body
    return bodies, dup


def _tx_type(v):
    if v is None:
        return None
    if isinstance(v, (int, np.integer)) and not isinstance(v, bool):
        return int(v)
    if isinstance(v, str) and v.lower().startswith("0x"):
        return int(v, 16)
    raise RecountError(f"transaction type of unexpected form: {v!r}")


def section6(f: Frame, tx_path: Path) -> dict:
    forged_pair = f.cols["class"] == "forged"
    rec = np.flatnonzero(forged_pair[f.cand]) if f.cand.size else np.zeros(0, np.int64)
    hashes = [str(f.rows[i]["tx"]).lower() for i in rec]
    bodies, dup = load_bodies(tx_path, set(hashes))
    ep = {v: k for k, v in ENTRY_POINTS.items()}
    c = {"forged_records": int(rec.size), "no_body": 0, "type_0x4": 0, "entry_point": 0,
         "type_0x4_and_entry_point": 0, "type_missing": 0, "sender_checked": 0}
    by_ep = {k: 0 for k in ENTRY_POINTS}
    tx_sets = {"no_body": set(), "type_0x4": set(), "entry_point": set()}
    for i, h in zip(rec, hashes):
        b = bodies.get(h)
        if b is None:
            c["no_body"] += 1
            tx_sets["no_body"].add(h)
            continue
        snd = f.rows[i]["sender"]
        if not isinstance(snd, str) or not snd:
            raise RecountError(f"forged record {int(i)} ({h}) has a body but no sender")
        if b[0] is None or b[0] != snd.lower():
            raise RecountError(f"body from {b[0]} differs from record sender {snd} ({h})")
        c["sender_checked"] += 1
        t = _tx_type(b[2])
        is4 = t == 4
        if t is None:
            c["type_missing"] += 1
        is_ep = b[1] in ep
        if is4:
            c["type_0x4"] += 1
            tx_sets["type_0x4"].add(h)
        if is_ep:
            c["entry_point"] += 1
            by_ep[ep[b[1]]] += 1
            tx_sets["entry_point"].add(h)
        if is4 and is_ep:
            c["type_0x4_and_entry_point"] += 1
    c["entry_point_by_version"] = by_ep
    c["distinct_tx"] = {"forged_records": len(set(hashes)),
                        **{k: len(v) for k, v in tx_sets.items()}}
    c["duplicate_body_lines"] = dup
    acc = np.unique(np.concatenate([f.o[forged_pair], f.s[forged_pair]]))
    c["designator_lookup"] = {"done": False, "reason": "network lookup outside this recount",
                              "accounts_of_forged_pairs": int(acc.size),
                              "forged_pairs": int(forged_pair.sum())}
    return c


def load_labels(root: Path) -> tuple[dict, dict]:
    """First label per address: eth-labels first, arbiscan second; files pinned by SOURCE.json."""
    eth_dir, arb_dir = root / ETH_LABELS, root / ARB_LABELS
    eth_src = json.loads((eth_dir / "SOURCE.json").read_text())
    arb_src = json.loads((arb_dir / "SOURCE.json").read_text())
    eth_file = eth_dir / "accounts.csv"
    arb_file = arb_dir / ARB_LABEL_FILE
    got = {"accounts.csv": sha256_file(eth_file), ARB_LABEL_FILE: sha256_file(arb_file)}
    want = {"accounts.csv": eth_src["sha256"], ARB_LABEL_FILE: arb_src["sha256"][ARB_LABEL_FILE]}
    for k in got:
        if got[k] != want[k]:
            raise RecountError(f"SHA-256 of {k} differs from its SOURCE.json")
    labels: dict = {}
    with open(eth_file, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            a = (r.get("address") or "").strip().lower()
            lab = (r.get("label") or "").strip()
            if a and lab and a not in labels:
                labels[a] = lab
    eth_n = len(labels)
    arb = json.loads(arb_file.read_text(encoding="utf-8"))
    for a, v in arb.items():
        a = a.strip().lower()
        labs = [x for x in (v.get("labels") or []) if str(x).strip()]
        if a not in labels and labs:
            labels[a] = str(labs[0]).strip()
    return labels, {"sha256": got, "addresses_eth_labels": eth_n,
                    "addresses_total": len(labels)}


def node_label_codes(nodes, labels: dict) -> np.ndarray:
    names = sorted(set(labels.values()))
    idx = {v: i for i, v in enumerate(names)}
    codes = np.full(len(nodes), -1, np.int64)
    for i, a in enumerate(nodes):
        lab = labels.get(str(a).lower())
        if lab is not None:
            codes[i] = idx[lab]
    return codes


def label_counts(out: Output, codes: np.ndarray) -> dict:
    lo, ls = codes[out.o], codes[out.s]
    both = (lo >= 0) & (ls >= 0)
    lm = codes[out.members]
    has = lm >= 0
    multi = 0
    if has.any():
        pairs = np.unique(np.stack([out.comp[has], lm[has]], axis=1), axis=0)
        multi = int((np.bincount(pairs[:, 0], minlength=out.entities) >= 2).sum())
    return {"pairs_both_labelled": int(both.sum()), "same_label": int((both & (lo == ls)).sum()),
            "different_labels": int((both & (lo != ls)).sum()),
            "entities_with_two_or_more_labels": multi}


# --------------------------------------------------------------------------------------- driver

def recount(raw: dict, chain: str, root: Path) -> dict:
    f = build_frame(raw)
    arms = arm_masks(f)
    outs = {name: heuristic(f.o[m], f.s[m], f.n) for name, m in arms.items()}
    rep = {"chain": chain, "limit": LIMIT,
           "frame": {"candidate_pairs": int(f.o.size), "nodes": f.n, "records": len(f.rows),
                     "records_on_registry_positive_pairs": f.rows_on_registry_positive_pairs,
                     "has_e8_columns": f.has_e8},
           "arms": {k: {"pairs": int(arms[k].sum()), "output": outs[k].summary()} for k in arms}}
    vouts = {}
    if f.has_e8:
        rep["section5"], vouts = section5(f, arms, outs)
    else:
        rep["section5"] = {"skipped": "no E8 columns on this chain"}
    rep["section6"] = section6(f, root / "data" / "transactions" / f"{chain}.jsonl")
    rep["section7"] = {"arms": {k: idempotence(v) for k, v in outs.items()},
                       "variants": {k: idempotence(v) for k, v in vouts.items()}}
    failing = [k for k, v in {**rep["section7"]["arms"], **rep["section7"]["variants"]}.items()
               if not v["idempotent"]]
    rep["section7"]["reading"] = "idempotent" if not failing else {"not idempotent": failing}
    labels, lab_meta = load_labels(root)
    codes = node_label_codes(f.nodes, labels)
    s8 = {"label_files": lab_meta,
          "arms": {k: label_counts(v, codes) for k, v in outs.items()},
          "variants": {k: label_counts(v, codes) for k, v in vouts.items()}}
    s8["reading"] = ("uninformative" if s8["arms"]["raw"]["pairs_both_labelled"]
                     < LABEL_READING_MIN_PAIRS else "counts reported")
    rep["section8"] = s8
    ok = (not f.has_e8) or rep["section5"]["e_minus_check"]["equal"]
    rep["status"] = "ok" if ok else "e_minus_mismatch"
    return rep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=sorted(FRAME_FILES))
    ap.add_argument("--out", required=True)
    ap.add_argument("--frame", help="frame pickle (default: the chain's frame in --frames-dir)")
    ap.add_argument("--frames-dir", default=str(DEFAULT_FRAMES_DIR))
    ap.add_argument("--root", default=str(PAPER_ROOT), help="paper directory (data/ below it)")
    a = ap.parse_args(argv)
    t0 = time.time()
    frame_path = Path(a.frame) if a.frame else Path(a.frames_dir) / FRAME_FILES[a.chain]
    frame_sha = sha256_file(frame_path)
    with open(frame_path, "rb") as fh:
        raw = pickle.load(fh)
    rep = recount(raw, a.chain, Path(a.root))
    side = frame_path.with_suffix(".json")
    side_sha = json.loads(side.read_text()).get("sha256") if side.exists() else None
    rep["frame"].update({"path": str(frame_path), "sha256": frame_sha,
                         "sidecar_sha256": side_sha,
                         "sidecar_matches": None if side_sha is None else side_sha == frame_sha})
    rep["code_sha256"] = sha256_file(Path(__file__).resolve())
    rep["seconds"] = round(time.time() - t0, 1)
    Path(a.out).write_text(json.dumps(rep, indent=1, sort_keys=False) + "\n")
    print(json.dumps({"chain": a.chain, "status": rep["status"], "seconds": rep["seconds"]}))
    return 0 if rep["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
