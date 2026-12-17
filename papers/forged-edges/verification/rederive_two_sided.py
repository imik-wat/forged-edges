#!/usr/bin/env python3
"""Independent recount of E15, the two-sided heuristic (`docs/EXPERIMENT_TWO_SIDED.md`, sections 2-7).

Purpose
    Recount, from the pulled transactions and logs of one chain, the frame of that chain and the
    design alone: the counts of section 3 by first failing condition, the drawing pairs, the
    two-sided arm and its output under the heuristic (limit 10), its comparison with the no-forged
    arm and (Arbitrum One, Optimism) with E_minus, the classes of section 6 and the set N of
    section 5. Written from the design only; nothing is imported from `scripts/`. The heuristic and
    the comparison rule follow `verification/rederive_review_checks.py` (itself independent of the
    run scripts). Only the standard library, numpy, scipy and pyarrow are used.

Definitions used (from the design)
    Drawing transaction (section 3). A selected transaction t draws for (o, s) if: (1) status is 1;
    (2) its input is exactly 100 bytes: selector 0x23b872dd and three 32-byte words, the first two
    (o and g) with their twelve high bytes zero, the third (w) positive; (3) s = from(t) and s != o;
    (4) its logs hold a Transfer log (topic 0 = keccak of `Transfer(address,address,uint256)`,
    topics 1 and 2 present, 32 bytes of data) emitted by to(t), with topic 1 = o, topic 2 = g and
    data = w (all as 32-byte words). A transaction that fails is counted under the FIRST failing
    condition, in this order: status, input longer than 100 bytes, input malformed (shorter than
    100 bytes, other selector, or a high byte of o or g not zero), zero amount, self (from = o),
    logs missing (the transaction has no log at all), no matching transfer; the rest draw.
    The pull holds topics 0 to 2 only, so "three topics" is checked as: topics 1 and 2 present and,
    if a `topic3` column exists, topic 3 absent.
    Two-sided arm (section 4): the candidate pairs (o, s) of the frame with some drawing
    transaction. No-forged arm: `class` != "forged". E_minus (Arbitrum One and Optimism):
    `e8_primary` == "owner_caused" and `w1_allowance_spent_only` != "1".
    Heuristic: over the candidate pairs of an arm, a pair is kept if the owner's out-degree and the
    spender's in-degree over ALL candidate pairs of the arm are both at most L = 10. Entities are
    the undirected connected components of the kept pairs; addresses are the nodes in a kept pair.
    Comparison of outputs A and B: pairs share = |A xor B| / |A union B| over kept pairs; addresses
    share likewise over member nodes; entities share = (eA + eB - 2 I) / (eA + eB - I), I = number
    of entities with exactly the same member set in both. Reading "moves" if any share >= 0.01,
    "barely" if all three < 0.001, "small" otherwise. An empty denominator gives a share of 0.
    Set N (section 5): drawing pairs that are not candidate pairs (including pairs with an address
    that is not a node of the frame), with neither o nor s known to be other than an active EOA
    (account kinds cache: code "a" is an active EOA, any other code another kind, an address
    outside the cache counts as possibly active) and s not a labelled exchange (Dune spellbook
    `cex_evms_addresses.sql`). Reported: |N| and how many of its pairs have both accounts in the
    cache as active EOAs.

Variant of E16, part 1 (`docs/EXPERIMENT_ROUND5_CHECKS.md`, section 3), option
`--ignore-trailing-input` (added on 2026-12-06, written from that section alone)
    Condition 2 becomes: the input is AT LEAST 100 bytes long and its first 100 bytes are the
    selector and three words as above (high bytes of o and g zero, w positive); further bytes are
    ignored. Every other condition, the order of the first-failing count, the arms, the comparisons,
    N and the classes are unchanged, so the report has the same structure. Under the option the
    first-failing key `input_longer_than_100_bytes` stays in the report and is always 0 (no input is
    rejected for its length any more); an input shorter than 100 bytes is still malformed.
    Added under the option only: `section3.inputs_cut_to_the_call` (transactions, of any status,
    whose input is longer than 100 bytes and starts with the selector), the diagnostics
    `input_longer_than_100_bytes`, `input_longer_other_selector`,
    `input_longer_high_bytes_not_zero`, and the section `against_exact`: the same decoding is run a
    second time under the exact condition of E15 on the same inputs, and the two two-sided arms are
    compared (`pairs_added`: pairs of the variant arm not in the exact arm; `pairs_lost`: pairs of
    the exact arm not in the variant arm, which must be 0 because the exact condition implies the
    variant one; a nonzero value raises), with the drawing transactions and drawing pairs added,
    the added pairs by class, the exact output and the comparison of the exact output (the E15
    output of the recount) with the variant output. Every report carries a top-level key
    `condition`: "exact_input" (default, E15) or "ignore_trailing_input" (the option). Apart from
    that key, the report without the option is unchanged.

Inputs
    `<runs>/e15/<chain>/transactions.parquet`, `logs.parquet`, `manifest.json` (SHA-256 and row
    counts checked against the manifest); the frame pickle (`<chain>_e11.pkl` for Arbitrum One and
    Optimism, `base.pkl` for Base); `data/account_status/<chain>.json`; the exchange list
    `data/labels/dune-spellbook/cex_evms_addresses.sql` (SHA-256 checked against `SOURCE.json`
    there when present); `results/reference_<chain>_w0-<last block>.json` for the registry
    contracts. Byte fields may be binary or hex strings; both are normalised to bytes here and
    reported as lower-case 0x hex. Integer fields may be integers, hex or decimal strings, or
    big-endian bytes.

Outputs
    A JSON report with every count, the paths and SHA-256 of the inputs and of this file.

Failure modes (all raise RecountError, nothing is skipped silently)
    A file whose SHA-256 or row count differs from the manifest; a manifest without a hash or row
    count for a file; a manifest block reached below the last block of record; a required column
    missing; a null hash, sender, target, input, status or block; a byte field of the wrong width;
    a hex string without the 0x prefix, of odd length or with a non-hex character; a duplicate
    transaction hash or (transaction hash, log index); a log of a transaction that was not returned;
    a target outside the registry contracts; a block beyond the last block of record; a registry
    with another number of contracts than the design states; frame keys missing, ids out of range,
    duplicate candidate pairs or duplicate nodes; an E8 column missing on Arbitrum One or Optimism;
    an exchange file whose SHA-256 differs from its SOURCE.json or that yields no address; an
    account code that is not one letter; first-failing counts that do not add up to the rows.

Complexity
    O(T + G) time and memory for T transactions and G logs, processed in batches of rows (numpy,
    no per-row Python loop over the pull except for the parsing of distinct integer strings);
    O(P + n) for P candidate pairs over n nodes.

Usage
    python -I verification/rederive_two_sided.py <chain> --out <report.json>
    python -I verification/rederive_two_sided.py <chain> --ignore-trailing-input --out <report.json>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pickle
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components

LIMIT = 10
MOVES_AT = 0.01
BARELY_BELOW = 0.001
INPUT_BYTES = 100
SELECTOR = bytes.fromhex("23b872dd")
TRANSFER_TOPIC = bytes.fromhex("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
ACTIVE_EOA = "a"
LAST_BLOCK = {"arbitrum-one": 491701806, "optimism": 155265270, "base": 49743280}
REGISTRY_SIZE = {"arbitrum-one": 8, "optimism": 8, "base": 6}
E_MINUS_CHAINS = ("arbitrum-one", "optimism")
FRAME_FILES = {"arbitrum-one": "arbitrum-one_e11.pkl", "optimism": "optimism_e11.pkl",
               "base": "base.pkl"}
DEFAULT_RUNS = Path("/Volumes/Crucial X9/forged_edges_runs")
PAPER_ROOT = Path(__file__).resolve().parent.parent
EXCHANGE_FILE = Path("data/labels/dune-spellbook/cex_evms_addresses.sql")
FRAME_KEYS = ("nodes", "o_ids", "s_ids", "n_nodes", "columns")
TX_COLUMNS = ("hash", "block_number", "transaction_index", "from", "to", "input", "status", "type")
LOG_COLUMNS = ("log_index", "address", "topic0", "topic1", "topic2", "data", "transaction_hash")
CONDITIONS = ("status", "input_longer_than_100_bytes", "input_malformed", "zero_amount", "self",
              "logs_missing", "no_matching_transfer")
CONDITION_EXACT = "exact_input"
CONDITION_TRAILING = "ignore_trailing_input"
BATCH_ROWS = 100_000
ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")
EXCHANGE_RE = re.compile(r"\(\s*(0x[0-9a-fA-F]{40})\s*,\s*'")


class RecountError(RuntimeError):
    """An input violates an assumption of the recount."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------------------ byte normalising

_HEX = np.full(256, -1, np.int16)
for _i, _c in enumerate(b"0123456789abcdef"):
    _HEX[_c] = _i
for _i, _c in enumerate(b"ABCDEF"):
    _HEX[_c] = 10 + _i


@dataclass
class ByteCol:
    """One batch of a byte column, binary or hex text, without copying the payload.

    length: payload length in BYTES per row (-1 for null); start: absolute position of the payload
    in `data` (after the 0x prefix for text); hexed: payload is ASCII hex (two characters a byte).
    """
    name: str
    null: np.ndarray
    length: np.ndarray
    start: np.ndarray
    data: np.ndarray
    hexed: bool


def byte_col(arr, name: str) -> ByteCol:
    """Normalise an arrow array of binary or hex strings. Raises on malformed hex text."""
    if isinstance(arr, pa.ChunkedArray):
        arr = arr.combine_chunks()
    if pa.types.is_dictionary(arr.type):
        arr = arr.dictionary_decode()
    n = len(arr)
    t = arr.type
    null = np.asarray(arr.is_null().to_numpy(zero_copy_only=False), bool)
    if pa.types.is_null(t):
        z = np.zeros(n, np.int64)
        return ByteCol(name, np.ones(n, bool), z - 1, z, np.zeros(0, np.uint8), False)
    bufs = arr.buffers()
    if pa.types.is_fixed_size_binary(t):
        w = t.byte_width
        data = np.frombuffer(bufs[1], np.uint8) if bufs[1] is not None else np.zeros(0, np.uint8)
        start = (np.arange(n, dtype=np.int64) + arr.offset) * w
        length = np.full(n, w, np.int64)
        length[null] = -1
        return ByteCol(name, null, length, start, data, False)
    if pa.types.is_binary(t) or pa.types.is_string(t):
        odt = np.int32
    elif pa.types.is_large_binary(t) or pa.types.is_large_string(t):
        odt = np.int64
    else:
        raise RecountError(f"column {name} has type {t}, neither binary nor string")
    offs = np.frombuffer(bufs[1], odt)[arr.offset: arr.offset + n + 1].astype(np.int64) \
        if n else np.zeros(1, np.int64)
    data = np.frombuffer(bufs[2], np.uint8) if bufs[2] is not None else np.zeros(0, np.uint8)
    start = offs[:-1].copy()
    raw = offs[1:] - offs[:-1]
    if pa.types.is_binary(t) or pa.types.is_large_binary(t):
        length = raw.copy()
        length[null] = -1
        return ByteCol(name, null, length, start, data, False)
    ok = ~null
    if ok.any():
        rl, st = raw[ok], start[ok]
        if (rl < 2).any():
            raise RecountError(f"column {name}: hex text shorter than the 0x prefix")
        p0, p1 = data[st], data[st + 1]
        if not ((p0 == ord("0")) & ((p1 == ord("x")) | (p1 == ord("X")))).all():
            raise RecountError(f"column {name}: hex text without the 0x prefix")
        if ((rl - 2) % 2).any():
            raise RecountError(f"column {name}: hex text of odd length")
        lo, hi = int(offs[0]), int(offs[-1])
        bad = np.flatnonzero(_HEX[data[lo:hi]] < 0) + lo
        if bad.size:
            row = np.searchsorted(offs, bad, side="right") - 1
            inside = ok[row] & (bad >= start[row] + 2)
            if inside.any():
                raise RecountError(f"column {name}: non-hex character in hex text")
    length = (raw - 2) // 2
    length[null] = -1
    return ByteCol(name, null, length, start + 2, data, True)


def fixed(col: ByteCol, rows: np.ndarray, width: int) -> np.ndarray:
    """The payloads of `rows` as a (k, width) uint8 array; every one must be `width` bytes."""
    rows = np.asarray(rows, np.int64)
    if rows.size == 0:
        return np.zeros((0, width), np.uint8)
    if (col.length[rows] != width).any():
        bad = int((col.length[rows] != width).sum())
        raise RecountError(f"column {col.name}: {bad} value(s) null or not {width} bytes")
    st = col.start[rows]
    if not col.hexed:
        return col.data[st[:, None] + np.arange(width)]
    ch = _HEX[col.data[st[:, None] + np.arange(2 * width)]]
    if (ch < 0).any():
        raise RecountError(f"column {col.name}: non-hex character")
    return (ch[:, 0::2] * 16 + ch[:, 1::2]).astype(np.uint8)


def prefix(col: ByteCol, rows: np.ndarray, width: int) -> np.ndarray:
    """The first `width` bytes of the payloads of `rows` as a (k, width) uint8 array.

    Every payload must be at least `width` bytes long (variant of E16, section 3); raises otherwise.
    """
    rows = np.asarray(rows, np.int64)
    if rows.size == 0:
        return np.zeros((0, width), np.uint8)
    short = col.length[rows] < width
    if short.any():
        raise RecountError(f"column {col.name}: {int(short.sum())} value(s) null or shorter than "
                           f"{width} bytes")
    st = col.start[rows]
    if not col.hexed:
        return col.data[st[:, None] + np.arange(width)]
    ch = _HEX[col.data[st[:, None] + np.arange(2 * width)]]
    if (ch < 0).any():
        raise RecountError(f"column {col.name}: non-hex character")
    return (ch[:, 0::2] * 16 + ch[:, 1::2]).astype(np.uint8)


def as_s(a: np.ndarray) -> np.ndarray:
    """(k, w) uint8 -> (k,) fixed-width bytes array (sortable, comparable)."""
    a = np.ascontiguousarray(a, np.uint8)
    if a.shape[0] == 0:
        return np.zeros(0, f"S{a.shape[1]}")
    return a.view(f"S{a.shape[1]}").ravel()


def s_hex(a: np.ndarray) -> list:
    """Fixed-width bytes array -> lower-case 0x hex strings (trailing zero bytes kept)."""
    w = a.dtype.itemsize
    u = np.ascontiguousarray(a).view(np.uint8).reshape(-1, w)
    return ["0x" + r.tobytes().hex() for r in u]


def _parse_int(v) -> int:
    if isinstance(v, (bytes, bytearray)):
        return int.from_bytes(v, "big")
    if isinstance(v, str):
        s = v.strip()
        if s[:2].lower() == "0x":
            if len(s) == 2:
                raise RecountError(f"integer text without digits: {v!r}")
            return int(s[2:], 16)
        if s.isdigit():
            return int(s)
    raise RecountError(f"integer of unexpected form: {v!r}")


def int_col(arr, name: str, allow_null: bool = False) -> tuple[np.ndarray, np.ndarray]:
    """Integers of an arrow array (integer, hex or decimal text, big-endian bytes) and null mask."""
    if isinstance(arr, pa.ChunkedArray):
        arr = arr.combine_chunks()
    if pa.types.is_dictionary(arr.type):
        arr = arr.dictionary_decode()
    t = arr.type
    null = np.asarray(arr.is_null().to_numpy(zero_copy_only=False), bool)
    if null.any() and not allow_null:
        raise RecountError(f"column {name}: {int(null.sum())} null value(s)")
    if pa.types.is_integer(t):
        vals = np.asarray(arr.fill_null(0).to_numpy(zero_copy_only=False)).astype(np.int64)
    elif pa.types.is_null(t):
        vals = np.zeros(len(arr), np.int64)
    elif (pa.types.is_string(t) or pa.types.is_large_string(t) or pa.types.is_binary(t)
          or pa.types.is_large_binary(t) or pa.types.is_fixed_size_binary(t)):
        enc = pc.dictionary_encode(arr)
        if isinstance(enc, pa.ChunkedArray):
            enc = enc.combine_chunks()
        table = np.array([_parse_int(v) for v in enc.dictionary.to_pylist()] or [0], np.int64)
        idx = np.asarray(enc.indices.fill_null(0).to_numpy(zero_copy_only=False), np.int64)
        vals = table[idx]
    else:
        raise RecountError(f"column {name} has type {t}, not an integer form")
    if (vals[~null] < 0).any():
        raise RecountError(f"column {name}: negative value")
    vals = vals.copy()
    vals[null] = -1
    return vals, null


def _require_columns(table: pa.Table, cols, what: str):
    missing = [c for c in cols if c not in table.column_names]
    if missing:
        raise RecountError(f"{what}: column(s) missing: {missing}")


# ----------------------------------------------------------------------------------------- logs

@dataclass
class LogIndex:
    tx_with_logs: np.ndarray     # sorted unique S32 hashes of transactions with any log
    transfer_keys: np.ndarray    # sorted unique S148: hash, address, topic1, topic2, data
    rows: int
    transfer_shaped: int


def scan_logs(logs: pa.Table, batch_rows: int = BATCH_ROWS) -> LogIndex:
    _require_columns(logs, LOG_COLUMNS, "logs")
    has_t3 = "topic3" in logs.column_names
    hashes, lidx, tkeys = [], [], []
    shaped = 0
    cols = list(LOG_COLUMNS) + (["topic3"] if has_t3 else [])
    for b in logs.select(cols).to_batches(max_chunksize=batch_rows):
        n = b.num_rows
        if n == 0:
            continue
        allr = np.arange(n)
        h = as_s(fixed(byte_col(b.column("transaction_hash"), "transaction_hash"), allr, 32))
        li, _ = int_col(b.column("log_index"), "log_index")
        addr = byte_col(b.column("address"), "address")
        t0 = byte_col(b.column("topic0"), "topic0")
        t1 = byte_col(b.column("topic1"), "topic1")
        t2 = byte_col(b.column("topic2"), "topic2")
        dat = byte_col(b.column("data"), "data")
        if addr.null.any():
            raise RecountError("logs: null address")
        cand = (t0.length == 32) & (t1.length == 32) & (t2.length == 32) & (dat.length == 32)
        if has_t3:
            cand &= byte_col(b.column("topic3"), "topic3").null
        ci = np.flatnonzero(cand)
        top0 = fixed(t0, ci, 32)
        is_tr = (top0 == np.frombuffer(TRANSFER_TOPIC, np.uint8)).all(axis=1)
        ti = ci[is_tr]
        shaped += int(ti.size)
        if ti.size:
            key = np.hstack([np.ascontiguousarray(h[ti]).view(np.uint8).reshape(-1, 32),
                             fixed(addr, ti, 20), fixed(t1, ti, 32), fixed(t2, ti, 32),
                             fixed(dat, ti, 32)])
            tkeys.append(as_s(key))
        fixed(addr, allr, 20)  # every log address must be 20 bytes
        hashes.append(h)
        lidx.append(li)
    h_all = np.concatenate(hashes) if hashes else np.zeros(0, "S32")
    l_all = np.concatenate(lidx) if lidx else np.zeros(0, np.int64)
    if h_all.size:
        key = np.hstack([np.ascontiguousarray(h_all).view(np.uint8).reshape(-1, 32),
                         l_all.astype(">u8").view(np.uint8).reshape(-1, 8)])
        if np.unique(as_s(key)).size != h_all.size:
            raise RecountError("logs: duplicate (transaction hash, log index)")
    tk = np.unique(np.concatenate(tkeys)) if tkeys else np.zeros(0, "S148")
    return LogIndex(np.unique(h_all), tk, int(h_all.size), shaped)


# --------------------------------------------------------------------------------- transactions

@dataclass
class TxScan:
    counts: dict
    pair_o: np.ndarray   # S20, unique drawing pairs (sorted by o then s)
    pair_s: np.ndarray
    tx_hashes: np.ndarray  # sorted unique S32


def _member(a: np.ndarray, sorted_b: np.ndarray) -> np.ndarray:
    if a.size == 0 or sorted_b.size == 0:
        return np.zeros(a.size, bool)
    pos = np.minimum(np.searchsorted(sorted_b, a), sorted_b.size - 1)
    return sorted_b[pos] == a


def scan_transactions(txs: pa.Table, logs: LogIndex, registry: np.ndarray, last_block: int,
                      batch_rows: int = BATCH_ROWS,
                      ignore_trailing_input: bool = False) -> TxScan:
    """First failing condition of section 3 for every transaction; drawing pairs.

    With `ignore_trailing_input` condition 2 is that of E16 section 3 (at least 100 bytes, the
    first 100 decoded, the rest ignored); otherwise that of E15 (exactly 100 bytes).
    """
    _require_columns(txs, TX_COLUMNS, "transactions")
    reg = np.unique(registry)
    first = {c: 0 for c in CONDITIONS}
    diag = Counter()
    kinds = Counter()
    draws = 0
    cut = 0
    hashes, d_o, d_s = [], [], []
    blk_min, blk_max = None, None
    sel = np.frombuffer(SELECTOR, np.uint8)
    for b in txs.select(list(TX_COLUMNS)).to_batches(max_chunksize=batch_rows):
        n = b.num_rows
        if n == 0:
            continue
        allr = np.arange(n)
        h = as_s(fixed(byte_col(b.column("hash"), "hash"), allr, 32))
        fr = fixed(byte_col(b.column("from"), "from"), allr, 20)
        to = fixed(byte_col(b.column("to"), "to"), allr, 20)
        status, _ = int_col(b.column("status"), "status")
        blk, _ = int_col(b.column("block_number"), "block_number")
        int_col(b.column("transaction_index"), "transaction_index")
        kind, knull = int_col(b.column("type"), "type", allow_null=True)
        inp = byte_col(b.column("input"), "input")
        if inp.null.any():
            raise RecountError(f"transactions: {int(inp.null.sum())} null input(s)")
        if not _member(as_s(to), reg).all():
            raise RecountError("transactions: a target outside the registry contracts")
        if blk.max() > last_block:
            raise RecountError(f"transactions: block {int(blk.max())} beyond {last_block}")
        blk_min = int(blk.min()) if blk_min is None else min(blk_min, int(blk.min()))
        blk_max = int(blk.max()) if blk_max is None else max(blk_max, int(blk.max()))
        for k, c in zip(*np.unique(np.where(knull, -1, kind), return_counts=True)):
            kinds["null" if k == -1 else str(int(k))] += int(c)
        hashes.append(h)

        L = inp.length
        i100 = np.flatnonzero(L == INPUT_BYTES)
        if ignore_trailing_input:
            idec = np.flatnonzero(L >= INPUT_BYTES)   # decoded: the first 100 bytes
            dec = prefix(inp, idec, INPUT_BYTES)
        else:
            idec = i100                               # decoded: exactly 100 bytes
            dec = fixed(inp, i100, INPUT_BYTES)
        exact = L[idec] == INPUT_BYTES                # all True without the option
        sel_ok = (dec[:, :4] == sel).all(axis=1)
        hi_ok = (dec[:, 4:16] == 0).all(axis=1) & (dec[:, 36:48] == 0).all(axis=1)
        well = np.zeros(n, bool)
        well[idec] = sel_ok & hi_ok
        zero = np.zeros(n, bool)
        zero[idec] = (dec[:, 68:100] == 0).all(axis=1)
        o_all = np.zeros((n, 20), np.uint8)
        o_all[idec] = dec[:, 16:36]
        selfm = np.zeros(n, bool)
        selfm[idec] = (fr[idec] == dec[:, 16:36]).all(axis=1)
        has_log = _member(h, logs.tx_with_logs)
        match = np.zeros(n, bool)
        if idec.size:
            key = np.hstack([np.ascontiguousarray(h[idec]).view(np.uint8).reshape(-1, 32),
                             to[idec], dec[:, 4:36], dec[:, 36:68], dec[:, 68:100]])
            match[idec] = _member(as_s(key), logs.transfer_keys)

        longer = (L > INPUT_BYTES) if not ignore_trailing_input else np.zeros(n, bool)
        masks = {"status": status != 1, "input_longer_than_100_bytes": longer,
                 "input_malformed": ~well, "zero_amount": zero, "self": selfm,
                 "logs_missing": ~has_log, "no_matching_transfer": ~match}
        left = np.ones(n, bool)
        for c in CONDITIONS:
            hit = left & masks[c]
            first[c] += int(hit.sum())
            left &= ~hit
        draws += int(left.sum())
        di = np.flatnonzero(left)
        d_o.append(as_s(o_all[di]))
        d_s.append(as_s(fr[di]))

        diag["input_exactly_100_bytes"] += int(i100.size)
        diag["input_shorter_than_100_bytes"] += int((L < INPUT_BYTES).sum())
        diag["input_100_bytes_other_selector"] += int((~sel_ok & exact).sum())
        diag["input_100_bytes_high_bytes_not_zero"] += int((sel_ok & ~hi_ok & exact).sum())
        if ignore_trailing_input:
            diag["input_longer_than_100_bytes"] += int((L > INPUT_BYTES).sum())
            diag["input_longer_other_selector"] += int((~sel_ok & ~exact).sum())
            diag["input_longer_high_bytes_not_zero"] += int((sel_ok & ~hi_ok & ~exact).sum())
            cut += int((sel_ok & ~exact).sum())
        diag["input_decoded"] += int(well.sum())
        diag["status_1_without_any_log"] += int(((status == 1) & ~has_log).sum())
        diag["with_any_log"] += int(has_log.sum())
        diag["decoded_with_matching_transfer_log"] += int((well & match).sum())
    h_all = np.concatenate(hashes) if hashes else np.zeros(0, "S32")
    tx_sorted = np.unique(h_all)
    if tx_sorted.size != h_all.size:
        raise RecountError(f"transactions: {h_all.size - tx_sorted.size} duplicate hash(es)")
    if logs.tx_with_logs.size and not _member(logs.tx_with_logs, tx_sorted).all():
        raise RecountError("logs: a log of a transaction that is not in the transactions file")
    rows = int(h_all.size)
    if sum(first.values()) + draws != rows:
        raise RecountError("first-failing counts and draws do not add up to the rows")
    po = np.concatenate(d_o) if d_o else np.zeros(0, "S20")
    ps = np.concatenate(d_s) if d_s else np.zeros(0, "S20")
    if po.size:
        k = np.unique(as_s(np.hstack([po.view(np.uint8).reshape(-1, 20),
                                      ps.view(np.uint8).reshape(-1, 20)])))
        ku = k.view(np.uint8).reshape(-1, 40)
        po, ps = as_s(ku[:, :20]), as_s(ku[:, 20:])
    counts = {"transactions": rows, "first_failing": first, "draws": draws,
              "drawing_transactions": draws, "drawing_pairs": int(po.size),
              "diagnostics": dict(diag), "kinds": dict(sorted(kinds.items())),
              "block_min": blk_min, "block_max": blk_max}
    if ignore_trailing_input:
        counts["inputs_cut_to_the_call"] = cut
    return TxScan(counts, po, ps, tx_sorted)


# --------------------------------------------------------------------------- heuristic, comparison

@dataclass(frozen=True)
class Output:
    """Output of the heuristic on one arm (keys: sorted codes o * n + s of the kept pairs)."""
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


def pair_codes(o, s, n: int) -> np.ndarray:
    if n > 0 and n > int(np.sqrt(np.iinfo(np.int64).max)) - 1:
        raise RecountError(f"n_nodes {n} too large for int64 pair codes")
    return np.asarray(o, np.int64) * np.int64(n) + np.asarray(s, np.int64)


def heuristic(o, s, n: int, limit: int = LIMIT) -> Output:
    """Degree limit over all candidate pairs of the arm, then undirected components (own code)."""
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


# ---------------------------------------------------------------------------------------- frame

@dataclass
class Frame:
    nodes: list
    index: dict
    n: int
    o: np.ndarray
    s: np.ndarray
    cols: dict
    has_e8: bool


def build_frame(raw: dict, chain: str) -> Frame:
    """Validate the frame dict (only the keys this recount needs). Raises RecountError."""
    for k in FRAME_KEYS:
        if k not in raw:
            raise RecountError(f"frame key missing: {k}")
    nodes = [str(a).lower() for a in raw["nodes"]]
    n = int(raw["n_nodes"])
    if n != len(nodes):
        raise RecountError("n_nodes differs from len(nodes)")
    bad = [a for a in nodes if not ADDRESS_RE.match(a)]
    if bad:
        raise RecountError(f"{len(bad)} frame node(s) not an address, e.g. {bad[0]!r}")
    index = {a: i for i, a in enumerate(nodes)}
    if len(index) != n:
        raise RecountError("duplicate frame nodes")
    o = np.asarray(raw["o_ids"], np.int64)
    s = np.asarray(raw["s_ids"], np.int64)
    p = o.size
    if s.size != p or o.ndim != 1:
        raise RecountError("o_ids and s_ids differ in length")
    if p and (o.min() < 0 or s.min() < 0 or o.max() >= n or s.max() >= n):
        raise RecountError("frame node id out of range")
    if np.unique(pair_codes(o, s, n)).size != p:
        raise RecountError("duplicate candidate pairs in the frame")
    cols = {}
    for name, col in raw["columns"].items():
        arr = np.asarray(col, dtype=object)
        if arr.size != p:
            raise RecountError(f"column {name} has {arr.size} entries, not {p}")
        cols[name] = arr.astype(str)
    if "class" not in cols:
        raise RecountError("column missing: class")
    e8 = [c in cols for c in ("e8_primary", "w1_allowance_spent_only")]
    if any(e8) and not all(e8):
        raise RecountError("only one of e8_primary and w1_allowance_spent_only is present")
    if chain in E_MINUS_CHAINS and not all(e8):
        raise RecountError(f"{chain}: the E8 columns are required for E_minus")
    return Frame(nodes, index, n, o, s, cols, all(e8))


# ------------------------------------------------------------------------- side inputs (parsing)

def parse_status(d: dict) -> dict:
    """Account kinds cache -> {lower-case address: one-letter code}."""
    if not isinstance(d, dict) or not isinstance(d.get("status"), dict):
        raise RecountError("account kinds cache without a 'status' dict")
    out = {}
    for a, c in d["status"].items():
        if not isinstance(c, str) or len(c) != 1:
            raise RecountError(f"account code not one letter: {a} -> {c!r}")
        a = str(a).lower()
        if a in out and out[a] != c:
            raise RecountError(f"conflicting account codes for {a}")
        out[a] = c
    return out


def parse_exchanges(text: str) -> set:
    found = {m.group(1).lower() for m in EXCHANGE_RE.finditer(text)}
    if not found:
        raise RecountError("no exchange address found in the exchange file")
    return found


def parse_registry(d: dict, chain: str) -> np.ndarray:
    try:
        contracts = d["inputs_described"]["registry"]["contracts"]
    except (KeyError, TypeError) as e:
        raise RecountError(f"registry contracts missing from the reference file: {e}") from e
    addrs = sorted({str(c["address"]).lower() for c in contracts})
    if len(addrs) != len(contracts) or len(addrs) != REGISTRY_SIZE[chain]:
        raise RecountError(f"{chain}: {len(addrs)} distinct registry contracts, design states "
                           f"{REGISTRY_SIZE[chain]}")
    for a in addrs:
        if not ADDRESS_RE.match(a):
            raise RecountError(f"registry contract not an address: {a!r}")
    return np.array([bytes.fromhex(a[2:]) for a in addrs], "S20")


def _manifest_entry(man: dict, fname: str) -> tuple[str, int]:
    """SHA-256 and row count of one file from the manifest; several layouts are accepted."""
    stem = fname.split(".")[0]
    found = {"sha256": set(), "rows": set()}

    def take(kind, v):
        if v is None:
            return
        if kind == "sha256":
            v = str(v).lower()
            if v.startswith("sha256:"):
                v = v[7:]
        else:
            try:
                v = int(v)
            except (TypeError, ValueError) as e:
                raise RecountError(f"manifest: row count of {fname} not an integer: {v!r}") from e
        found[kind].add(v)

    def from_entry(e):
        if isinstance(e, str):
            take("sha256", e)
        elif isinstance(e, dict):
            take("sha256", e.get("sha256"))
            for rk in ("rows", "row_count", "num_rows", "n_rows"):
                take("rows", e.get(rk))

    files = man.get("files")
    if isinstance(files, dict):
        for key in (fname, stem):
            from_entry(files.get(key))
    elif isinstance(files, list):
        for e in files:
            if isinstance(e, dict):
                nm = e.get("name") or e.get("file") or e.get("path")
                if nm is not None and Path(str(nm)).name in (fname, stem):
                    from_entry(e)
    for key in (fname, stem):
        v = man.get(key)
        if isinstance(v, int) and not isinstance(v, bool):
            take("rows", v)  # layout of the run script: top-level row count per stem
        else:
            from_entry(v)
    for hk in ("sha256", "hashes", "sha256s"):
        d = man.get(hk)
        if isinstance(d, dict):
            for key in (fname, stem):
                take("sha256", d.get(key))
    for rk in ("rows", "row_counts", "counts"):
        d = man.get(rk)
        if isinstance(d, dict):
            for key in (fname, stem):
                v = d.get(key)
                if isinstance(v, (int, str)) and not isinstance(v, bool):
                    take("rows", v)
    for kind in found:
        if len(found[kind]) != 1:
            raise RecountError(f"manifest: {len(found[kind])} distinct {kind} value(s) for {fname}")
    return found["sha256"].pop(), found["rows"].pop()


def _manifest_block_reached(man: dict):
    for k in ("block_reached", "last_block_reached", "reached_block", "to_block_reached",
              "reached"):
        if isinstance(man.get(k), int):
            return man[k]
    br = man.get("block_range")
    if isinstance(br, dict):
        for k in ("reached", "last_reached", "to", "end", "last"):
            if isinstance(br.get(k), int):
                return br[k]
    return None


def check_manifest(man: dict, files: dict, chain: str) -> dict:
    """files: {name: (path, sha256, rows)}. Raises on any disagreement."""
    if "chain" in man and man["chain"] != chain:
        raise RecountError(f"manifest chain {man['chain']!r} is not {chain}")
    res = {}
    for name, (path, sha, rows) in files.items():
        msha, mrows = _manifest_entry(man, name)
        if msha != sha:
            raise RecountError(f"SHA-256 of {name} differs from the manifest")
        if mrows != rows:
            raise RecountError(f"{name}: {rows} rows, manifest states {mrows}")
        res[name] = {"sha256": sha, "rows": rows, "manifest_agrees": True}
    reached = _manifest_block_reached(man)
    if reached is not None and reached < LAST_BLOCK[chain]:
        raise RecountError(f"manifest block reached {reached} below {LAST_BLOCK[chain]}")
    res["block_reached"] = reached
    res["block_reached_stated"] = reached is not None
    return res


# ------------------------------------------------------------------------------------- recount

@dataclass
class Join:
    """Drawing pairs of one scan joined to the candidate pairs of the frame."""
    po_hex: list
    ps_hex: list
    oi: np.ndarray
    si: np.ndarray
    both_nodes: np.ndarray
    is_cand: np.ndarray     # per drawing pair: is a candidate pair
    two_mask: np.ndarray    # per candidate pair: has a drawing transaction (the two-sided arm)


def join_frame(ts: TxScan, f: Frame, cand_codes: np.ndarray, cand_sorted: np.ndarray) -> Join:
    po_hex, ps_hex = s_hex(ts.pair_o), s_hex(ts.pair_s)
    oi = np.array([f.index.get(a, -1) for a in po_hex], np.int64)
    si = np.array([f.index.get(a, -1) for a in ps_hex], np.int64)
    both_nodes = (oi >= 0) & (si >= 0)
    draw_codes = pair_codes(oi[both_nodes], si[both_nodes], f.n)
    is_cand = np.zeros(oi.size, bool)
    is_cand[np.flatnonzero(both_nodes)] = _member(draw_codes, cand_sorted)
    two_mask = _member(cand_codes, np.sort(draw_codes))
    if int(two_mask.sum()) != int(is_cand.sum()):
        raise RecountError("two-sided arm size differs between the two directions of the join")
    return Join(po_hex, ps_hex, oi, si, both_nodes, is_cand, two_mask)


def _pair_bytes(ts: TxScan) -> np.ndarray:
    """Drawing pairs of a scan as sorted unique S40 (o then s)."""
    if ts.pair_o.size == 0:
        return np.zeros(0, "S40")
    return np.unique(as_s(np.hstack([ts.pair_o.view(np.uint8).reshape(-1, 20),
                                     ts.pair_s.view(np.uint8).reshape(-1, 20)])))


def against_exact(txs: pa.Table, li: LogIndex, f: Frame, chain: str, registry: np.ndarray,
                  batch_rows: int, ts_var: TxScan, j_var: Join, out_var: Output,
                  cand_codes: np.ndarray, cand_sorted: np.ndarray) -> dict:
    """The variant two-sided arm against the exact (E15) one, both decoded by this file."""
    ts_x = scan_transactions(txs, li, registry, LAST_BLOCK[chain], batch_rows,
                             ignore_trailing_input=False)
    j_x = join_frame(ts_x, f, cand_codes, cand_sorted)
    added = j_var.two_mask & ~j_x.two_mask
    lost = j_x.two_mask & ~j_var.two_mask
    pv, px = _pair_bytes(ts_var), _pair_bytes(ts_x)
    dp_added = int(np.setdiff1d(pv, px, assume_unique=True).size)
    dp_lost = int(np.setdiff1d(px, pv, assume_unique=True).size)
    if int(lost.sum()) or dp_lost or ts_var.counts["draws"] < ts_x.counts["draws"]:
        raise RecountError("the variant condition loses a pair or a drawing transaction of the "
                           "exact condition, which it must contain")
    out_x = heuristic(f.o[j_x.two_mask], f.s[j_x.two_mask], f.n)
    cls = f.cols["class"]
    by_class = {c: int((added & (cls == c)).sum())
                for c in sorted(set(cls[added].tolist()) | {"owner_caused", "forged", "unresolved"})}
    return {
        "exact_condition": CONDITION_EXACT,
        "exact_drawing_transactions": ts_x.counts["draws"],
        "exact_drawing_pairs": int(px.size),
        "exact_two_sided_arm_pairs": int(j_x.two_mask.sum()),
        "variant_two_sided_arm_pairs": int(j_var.two_mask.sum()),
        "drawing_transactions_added": ts_var.counts["draws"] - ts_x.counts["draws"],
        "drawing_pairs_added": dp_added,
        "drawing_pairs_lost": dp_lost,
        "pairs_added": int(added.sum()),
        "pairs_lost": int(lost.sum()),
        "pairs_added_by_class": by_class,
        "exact_output": out_x.summary(),
        "kept_pairs_added": int(np.setdiff1d(out_var.keys, out_x.keys).size),
        "kept_pairs_lost": int(np.setdiff1d(out_x.keys, out_var.keys).size),
        "exact_output_vs_variant_output": compare(out_x, out_var),
    }


def recount(txs: pa.Table, logs: pa.Table, raw_frame: dict, chain: str, registry: np.ndarray,
            status: dict, exchanges: set, batch_rows: int = BATCH_ROWS,
            ignore_trailing_input: bool = False) -> dict:
    if chain not in LAST_BLOCK:
        raise RecountError(f"unknown chain {chain}")
    f = build_frame(raw_frame, chain)
    li = scan_logs(logs, batch_rows)
    ts = scan_transactions(txs, li, registry, LAST_BLOCK[chain], batch_rows,
                           ignore_trailing_input=ignore_trailing_input)
    rep = {"chain": chain,
           "condition": CONDITION_TRAILING if ignore_trailing_input else CONDITION_EXACT,
           "limit": LIMIT, "last_block": LAST_BLOCK[chain],
           "logs": {"rows": li.rows, "transfer_shaped": li.transfer_shaped,
                    "transactions_with_logs": int(li.tx_with_logs.size)},
           "section3": ts.counts}

    # drawing pairs -> node ids
    cand_codes = pair_codes(f.o, f.s, f.n)
    cand_sorted = np.sort(cand_codes)
    jn = join_frame(ts, f, cand_codes, cand_sorted)
    po_hex, ps_hex = jn.po_hex, jn.ps_hex
    oi, both_nodes, is_cand, two_mask = jn.oi, jn.both_nodes, jn.is_cand, jn.two_mask

    # outputs
    arms = {"two_sided": two_mask, "no_forged": f.cols["class"] != "forged"}
    if chain in E_MINUS_CHAINS:
        arms["E_minus"] = ((f.cols["e8_primary"] == "owner_caused")
                           & (f.cols["w1_allowance_spent_only"] != "1"))
    outs = {k: heuristic(f.o[m], f.s[m], f.n) for k, m in arms.items()}
    ts_out = outs["two_sided"]
    two_codes_sorted = np.sort(cand_codes[two_mask])
    rep["arms"] = {k: {"pairs": int(m.sum()), "output": outs[k].summary()} for k, m in arms.items()}
    comps = {}
    for ref in [k for k in arms if k != "two_sided"]:
        c = compare(outs[ref], ts_out)
        kept_ref = outs[ref].keys
        in_arm = int(_member(kept_ref, two_codes_sorted).sum())
        in_out = int(_member(kept_ref, ts_out.keys).sum())
        c["reference_kept_pairs"] = int(kept_ref.size)
        c["reference_kept_in_two_sided_arm"] = in_arm
        c["reference_kept_in_two_sided_arm_share"] = (in_arm / kept_ref.size) if kept_ref.size \
            else None
        c["reference_kept_in_two_sided_output"] = in_out
        comps[f"{ref}_vs_two_sided"] = c
    rep["section4"] = {
        "drawing_pairs": int(oi.size),
        "drawing_pairs_both_addresses_nodes": int(both_nodes.sum()),
        "drawing_pairs_candidate": int(is_cand.sum()),
        "two_sided_arm_pairs": int(two_mask.sum()),
        "two_sided_output": ts_out.summary(),
        "comparisons": comps,
        "e_minus": "computed" if chain in E_MINUS_CHAINS else "no E_minus arm on this chain",
    }

    # section 6: classes
    cls = f.cols["class"]
    kept_mask = _member(cand_codes, ts_out.keys)
    by_class = {}
    for c in sorted(set(cls[two_mask].tolist()) | {"owner_caused", "forged", "unresolved"}):
        m = two_mask & (cls == c)
        by_class[c] = {"two_sided_pairs": int(m.sum()), "kept": int((m & kept_mask).sum())}
    if sum(v["two_sided_pairs"] for v in by_class.values()) != int(two_mask.sum()):
        raise RecountError("classes of the two-sided arm do not add up")
    rep["section6"] = by_class

    # section 5: set N
    non = np.flatnonzero(~is_cand)
    excl_kind = excl_exch = in_n = both_active = 0
    for i in non:
        a, b = po_hex[i], ps_hex[i]
        ka, kb = status.get(a), status.get(b)
        if (ka is not None and ka != ACTIVE_EOA) or (kb is not None and kb != ACTIVE_EOA):
            excl_kind += 1
            continue
        if b in exchanges:
            excl_exch += 1
            continue
        in_n += 1
        if ka == ACTIVE_EOA and kb == ACTIVE_EOA:
            both_active += 1
    if excl_kind + excl_exch + in_n != non.size:
        raise RecountError("the partition of the non-candidate drawing pairs does not add up")
    rep["section5"] = {"drawing_pairs_not_candidate": int(non.size),
                       "excluded_known_other_kind": excl_kind,
                       "excluded_spender_exchange": excl_exch,
                       "N": in_n, "N_both_active_in_cache": both_active,
                       "N_empty": in_n == 0}
    if ignore_trailing_input:
        rep["against_exact"] = against_exact(txs, li, f, chain, registry, batch_rows, ts, jn,
                                             ts_out, cand_codes, cand_sorted)
    return rep


# --------------------------------------------------------------------------------------- driver

def _read_parquet(path: Path, cols, what: str) -> pa.Table:
    pf = pq.ParquetFile(path)
    names = pf.schema_arrow.names
    missing = [c for c in cols if c not in names]
    if missing:
        raise RecountError(f"{what}: column(s) missing: {missing}")
    extra = ["topic3"] if (what == "logs" and "topic3" in names) else []
    t = pq.read_table(path, columns=list(cols) + extra)
    if t.num_rows != pf.metadata.num_rows:
        raise RecountError(f"{what}: rows read differ from the parquet metadata")
    return t


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=sorted(FRAME_FILES))
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs-dir", default=str(DEFAULT_RUNS))
    ap.add_argument("--pull-dir", help="directory of the pull (default <runs>/e15/<chain>)")
    ap.add_argument("--frame", help="frame pickle (default <runs>/frames/<chain file>)")
    ap.add_argument("--root", default=str(PAPER_ROOT), help="paper directory")
    ap.add_argument("--status-file", help="default <root>/data/account_status/<chain>.json")
    ap.add_argument("--exchange-file", help=f"default <root>/{EXCHANGE_FILE}")
    ap.add_argument("--registry-file", help="default <root>/results/reference_<chain>_w0-<last>.json")
    ap.add_argument("--batch-rows", type=int, default=BATCH_ROWS)
    ap.add_argument("--ignore-trailing-input", action="store_true",
                    help="condition 2 of E16 section 3: at least 100 bytes, trailing bytes ignored")
    a = ap.parse_args(argv)
    t0 = time.time()
    chain, root, runs = a.chain, Path(a.root), Path(a.runs_dir)
    pull = Path(a.pull_dir) if a.pull_dir else runs / "e15" / chain
    paths = {
        "transactions": pull / "transactions.parquet",
        "logs": pull / "logs.parquet",
        "manifest": pull / "manifest.json",
        "frame": Path(a.frame) if a.frame else runs / "frames" / FRAME_FILES[chain],
        "account_status": Path(a.status_file) if a.status_file
        else root / "data" / "account_status" / f"{chain}.json",
        "exchanges": Path(a.exchange_file) if a.exchange_file else root / EXCHANGE_FILE,
        "registry": Path(a.registry_file) if a.registry_file
        else root / "results" / f"reference_{chain}_w0-{LAST_BLOCK[chain]}.json",
    }
    for k, p in paths.items():
        if not p.is_file():
            raise RecountError(f"input {k} not found: {p}")
    inputs = {k: {"path": str(p), "sha256": sha256_file(p)} for k, p in paths.items()}

    txs = _read_parquet(paths["transactions"], TX_COLUMNS, "transactions")
    logs = _read_parquet(paths["logs"], LOG_COLUMNS, "logs")
    man = json.loads(paths["manifest"].read_text())
    mcheck = check_manifest(man, {
        "transactions.parquet": (paths["transactions"], inputs["transactions"]["sha256"],
                                 txs.num_rows),
        "logs.parquet": (paths["logs"], inputs["logs"]["sha256"], logs.num_rows)}, chain)

    src = paths["exchanges"].parent / "SOURCE.json"
    pin = None
    if src.is_file():
        pins = json.loads(src.read_text()).get("sha256", {})
        pin = pins.get(paths["exchanges"].name) if isinstance(pins, dict) else None
        if pin is None:
            raise RecountError(f"{src} has no SHA-256 for {paths['exchanges'].name}")
        if pin != inputs["exchanges"]["sha256"]:
            raise RecountError("SHA-256 of the exchange file differs from its SOURCE.json")
    inputs["exchanges"]["source_json_pin_checked"] = pin is not None
    exchanges = parse_exchanges(paths["exchanges"].read_text(encoding="utf-8"))
    status = parse_status(json.loads(paths["account_status"].read_text()))
    registry = parse_registry(json.loads(paths["registry"].read_text()), chain)
    side = paths["frame"].with_suffix(".json")
    side_sha = json.loads(side.read_text()).get("sha256") if side.is_file() else None
    if side_sha is not None and side_sha != inputs["frame"]["sha256"]:
        raise RecountError("frame SHA-256 differs from its sidecar")
    inputs["frame"]["sidecar_matches"] = None if side_sha is None else True
    with open(paths["frame"], "rb") as fh:
        raw = pickle.load(fh)

    rep = recount(txs, logs, raw, chain, registry, status, exchanges, a.batch_rows,
                  ignore_trailing_input=a.ignore_trailing_input)
    rep["inputs"] = inputs
    rep["manifest_check"] = mcheck
    rep["side_inputs"] = {"exchange_addresses": len(exchanges), "account_codes": len(status),
                          "registry_contracts": int(registry.size)}
    rep["code_sha256"] = sha256_file(Path(__file__).resolve())
    rep["seconds"] = round(time.time() - t0, 1)
    rep["status"] = "ok"
    Path(a.out).write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({"chain": chain, "condition": rep["condition"], "status": "ok",
                      "seconds": rep["seconds"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
