#!/usr/bin/env python3
"""Effect-size test for the forged-edges topic: how much of a chain's ERC-20 counterparty graph
exists only through records that anyone could have written.

Research goal
-------------
Transfer records split into *authored* (positive value on a
registry token: only the sender can cause one) and *nominal* (zero value, or an emitter outside the
registry: anyone can cause one). The prediction tested here (P3) is that the share of links supported ONLY by
nominal records is large where address poisoning is heavy. This script measures that share at the
base of every forensic method, the counterparty relation "s appears to have transferred to r", on
complete histories. It is the kill test for the topic: if the share is negligible, there is no
paper.

What is measured
----------------
Every ERC-20 `Transfer` log (32-byte data, both topics present) gets one class bit:

    A   authored      registry token, value > 0
    Z   zero          registry token, value = 0
    C   counterfeit   emitter is an EXACT impersonator of a registry token (any value)
    D   decorated     emitter is a decorated impersonator (any value) -- reported, never headline
    O   other         any other emitter, value > 0  -- the unverified long tail, NOT "forged"
    OZ  other-zero    any other emitter, value = 0

Records whose sender or recipient is systemic (first three bytes zero: the zero address, burns,
precompiles, vanity-zero -- the detection pipeline's own rule, `detect._excluded`) and self-pairs are
dropped from the pair statistics and counted. For every distinct directed pair (s, r) the class bits
of all its records are OR-ed. A pair is *forged-only* if it has a Z or C bit and no A bit.

Three views, because an analyst can filter in three ways:
    allowlist  registry contracts only:            Z-without-A / (pairs with A or Z)
    symbol     registry + exact counterfeits:      (Z or C)-without-A / (pairs with A, Z or C)
    raw        every ERC-20 row:                   the same numerator over all pairs
Per nominal sender: the number of distinct recipients that are authored (a) and forged-only (f).

Readings fixed BEFORE the first full run (2026-11-16). They are reading aids of mine, not tests:
    large        symbol-view pair share >= 5%, OR >= 10% of active senders (a >= 1) have f >= 1
    negligible   symbol-view pair share <  1%, AND < 2% of active senders have f >= 1
    intermediate otherwise

Assumptions and what could invalidate the result
------------------------------------------------
* Z is an UPPER bound on third-party writes: a sender's own zero-value transfer is also Z, and the
  corpus holds no transaction signer to tell them apart.
* C is a LOWER bound: impersonators were searched only among the contracts whose metadata the
  pipeline resolved (the volume head), see results/<chain>_fake_tokens.csv.
* A is restricted to the registry (eight tokens on Arbitrum). A genuine relation carried only by a
  long-tail token is in O, so the symbol view describes the graph of registry tokens, not all value.
* Whole history, no time order; in-neighbourhoods are not profiled per account.

Architecture
------------
Pass 1 (one worker per chunk): decode, classify, de-duplicate pairs inside each batch, and append
41-byte records (40-byte pair key, 1-byte mask) to partition files chosen by two bytes from the
middle of the SENDER address, so every pair of a sender lands in one partition. Pass 2 (one worker
per partition): OR the masks of each pair, histogram the masks, and aggregate per sender. Exact:
pairs are compared on their 40 bytes, never on a hash.

Validation built in (full runs only; a mismatch exits non-zero and marks the artefact):
    V1  rows with non-empty data  == results/<chain>_detection.json : total_erc20_transfers
    V2  Z rows with non-systemic endpoints == ... : ztt_candidates
Both reproduce published counts with code that shares nothing with `analysis/src/detect.py` except
the registry and the constants.

Sensitivity
-----------
The systemic rule is inherited from the detection pipeline, and it also drops legitimate contracts
with vanity-zero addresses. `--systemic-bytes 20` keeps everything except the zero address itself
(mints and burns). That run cannot be compared with V2, whose published count uses the inherited
rule, so only V1 applies and the artefact carries a `_sys20` suffix.

Failure modes (all loud)
------------------------
No completed chunk; a topic or address of unexpected width; a non-hex character; overlapping token
sets; a partition file whose size is not a multiple of 41; too little free disk; a validation
mismatch. Nothing is silently skipped except chunks without `_DONE`, which are listed.

Complexity: O(rows) time; pass 1 memory O(batch), pass 2 memory O(largest partition).
Dependencies: numpy, pyarrow; `analysis/src/{dataio,registry}.py`. No network.
Limitations and next steps: see the assumptions above; a transaction-signer pull would turn Z from
an upper bound into a measurement.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[3]
if str(REPO / "analysis") not in sys.path:
    sys.path.insert(0, str(REPO / "analysis"))

from src.dataio import ERC20_DATA_HEXLEN, ZERO_DATA, chunk_dirs  # noqa: E402

# Chains whose registry is a file of this tree, not an entry of `analysis/config/tokens.json`
# (that file is shared with other papers and is not edited here). E18 (Ethereum mainnet) uses the
# nine-token registry of the group's earlier study, copied unchanged (`config/tokens_eth.SOURCE.json`).
REGISTRY_CONFIG = {"eth": Path(__file__).resolve().parents[1] / "config" / "tokens_eth.json"}
# Chains for which no list of impersonator tokens was built (E18 design, section 4.4). Their
# classes C and D fall into O and OZ; this changes no evidence kind of the attribution. Every other
# chain still needs its file, and a chain listed here must not have one.
NO_IMPERSONATOR_LIST = {"eth": "not built (docs/EXPERIMENT_ETHEREUM.md, section 4.4)"}


def registry_config(chain: str) -> Path | None:
    """The registry file of `chain` if it is one of this tree, else None (the shared default)."""
    return REGISTRY_CONFIG.get(chain)


def impersonator_list(chain: str) -> str:
    """How the impersonator sets of `chain` were obtained, for the artefacts."""
    return NO_IMPERSONATOR_LIST.get(chain, "results/<chain>_fake_tokens.csv")

# --- class bits ---------------------------------------------------------------------------------
A, Z, C, D, O, OZ = 1, 2, 4, 8, 16, 32
BIT_NAMES = {A: "A_authored", Z: "Z_zero", C: "C_counterfeit_exact", D: "D_counterfeit_decorated",
             O: "O_other", OZ: "OZ_other_zero"}
N_MASKS = 64

TOPIC_HEXLEN = 2 + 64                    # "0x" + 32 bytes
ADDRESS_HEXLEN = 2 + 40                  # "0x" + 20 bytes
TOPIC_ADDR_START = TOPIC_HEXLEN - 40     # the address is the last 20 bytes of the topic
SYSTEMIC_ZERO_BYTES = 3                  # == detect.EXCLUDE_LEADING_ZEROS (6 nibbles)
KEY_BYTES = 40                           # sender (20) + recipient (20)
REC_BYTES = KEY_BYTES + 1                # + mask
SCAN_COLUMNS = ["address", "data", "topic1", "topic2"]
BATCH_ROWS = 1_000_000
N_PARTITIONS = 128
PARTITION_BYTE = 8                       # two bytes from the middle of the sender: vanity-proof
DEFAULT_WORKERS = 12                     # machine rule: <= 12 workers for experiments
MIN_FREE_BYTES_PER_ROW = REC_BYTES       # worst case: nothing de-duplicates

READINGS = {
    "fixed_on": "2026-11-16, before the first full run",
    "large": "symbol-view forged-only pair share >= 0.05 OR share of active senders with a "
             "forged-only recipient >= 0.10",
    "negligible": "symbol-view forged-only pair share < 0.01 AND share of active senders with a "
                  "forged-only recipient < 0.02",
    "intermediate": "otherwise",
}

_HEX_LUT = np.full(256, 255, dtype=np.uint8)
for _i, _ch in enumerate("0123456789abcdef"):
    _HEX_LUT[ord(_ch)] = _i
    _HEX_LUT[ord(_ch.upper())] = _i


# ================================================================================================
# Pure helpers
# ================================================================================================
def fixed_width_matrix(arr, width: int) -> np.ndarray:
    """View an Arrow string array whose values all have `width` bytes as an (n, width) uint8 matrix.

    Inputs: a pyarrow StringArray or ChunkedArray without nulls. Output: a read-only view when the
    array is a single chunk. Raises ValueError on a null or on any value of another width, because
    a silent mis-slice would decode the wrong twenty bytes as an address. O(n).
    """
    import pyarrow as pa

    if isinstance(arr, pa.ChunkedArray):
        arr = arr.combine_chunks() if arr.num_chunks != 1 else arr.chunk(0)
    if pa.types.is_large_string(arr.type):
        arr = arr.cast(pa.string())
    if not pa.types.is_string(arr.type):
        raise ValueError(f"expected a string array, got {arr.type}")
    n = len(arr)
    if n == 0:
        return np.empty((0, width), dtype=np.uint8)
    if arr.null_count:
        raise ValueError(f"{arr.null_count} null value(s) in a column that must be complete")
    _validity, offsets_buf, data_buf = arr.buffers()
    offsets = np.frombuffer(offsets_buf, dtype=np.int32, count=n + 1, offset=arr.offset * 4)
    if not np.all(np.diff(offsets) == width):
        bad = int(np.count_nonzero(np.diff(offsets) != width))
        raise ValueError(f"{bad} of {n} values are not {width} bytes wide")
    flat = np.frombuffer(data_buf, dtype=np.uint8, count=n * width, offset=int(offsets[0]))
    return flat.reshape(n, width)


def hex_to_bytes(mat: np.ndarray) -> np.ndarray:
    """Decode an (n, 2k) matrix of ASCII hex characters to an (n, k) uint8 matrix.

    Raises ValueError on any non-hex character (either case is accepted). O(n*k).
    """
    if mat.shape[1] % 2:
        raise ValueError("hex width must be even")
    vals = _HEX_LUT[mat]
    if (vals == 255).any():
        raise ValueError("non-hex character in an address field")
    return ((vals[:, 0::2] << 4) | vals[:, 1::2]).astype(np.uint8)


def topic_addresses(arr) -> tuple[np.ndarray, int]:
    """Addresses (n, 20) from 32-byte topics, plus the number of topics whose upper 12 bytes are
    not zero. The pipeline takes the last twenty bytes regardless; so does this, and it counts the
    dirty ones so the choice is visible."""
    mat = fixed_width_matrix(arr, TOPIC_HEXLEN)
    if len(mat) and not (np.all(mat[:, 0] == ord("0")) and np.all(mat[:, 1] == ord("x"))):
        raise ValueError("topic without 0x prefix")
    dirty = int(np.count_nonzero((mat[:, 2:TOPIC_ADDR_START] != ord("0")).any(axis=1)))
    return hex_to_bytes(mat[:, TOPIC_ADDR_START:]), dirty


def systemic(addr20: np.ndarray, zero_bytes: int = SYSTEMIC_ZERO_BYTES) -> np.ndarray:
    """True where an address starts with `zero_bytes` zero bytes. The default (3 bytes, 6 nibbles)
    is the pipeline's rule; 20 leaves only the zero address."""
    if not 1 <= zero_bytes <= 20:
        raise ValueError("zero_bytes must be between 1 and 20")
    return (addr20[:, :zero_bytes] == 0).all(axis=1)


def partition_ids(sender20: np.ndarray, n_partitions: int) -> np.ndarray:
    """Partition of each sender, from two bytes in the middle of the address."""
    word = (sender20[:, PARTITION_BYTE].astype(np.uint32) << 8) | sender20[:, PARTITION_BYTE + 1]
    return (word % n_partitions).astype(np.uint32)


def class_masks(is_registry, is_exact, is_decorated, is_zero) -> np.ndarray:
    """One class bit per record from four boolean vectors. The three token sets must be disjoint
    (checked at load time); a row in none of them is the long tail."""
    other = ~(is_registry | is_exact | is_decorated)
    mask = np.zeros(len(is_zero), dtype=np.uint8)
    mask[is_registry & ~is_zero] = A
    mask[is_registry & is_zero] = Z
    mask[is_exact] = C
    mask[is_decorated] = D
    mask[other & ~is_zero] = O
    mask[other & is_zero] = OZ
    return mask


def dedupe(keys: np.ndarray, masks: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """OR the masks of identical keys. keys: (n, w) uint8; masks: (n,) uint8.

    Returns (unique_keys (m, w), or_masks (m,)), in no particular order. Exact: keys are grouped on
    their bytes by Arrow's hash aggregation over a fixed-size-binary column. O(n) expected.
    """
    import pyarrow as pa

    n, w = keys.shape
    if n == 0:
        return keys.reshape(0, w), masks[:0]
    keys = np.ascontiguousarray(keys)
    fsb = pa.FixedSizeBinaryArray.from_buffers(pa.binary(w), n, [None, pa.py_buffer(keys)])
    cols = {"k": fsb}
    aggs = []
    for bit in range(6):
        cols[f"b{bit}"] = pa.array(((masks >> bit) & 1).astype(np.uint8))
        aggs.append((f"b{bit}", "max"))
    out = pa.table(cols).group_by("k", use_threads=False).aggregate(aggs)
    k = out.column("k").combine_chunks()
    m = len(k)
    uk = np.frombuffer(k.buffers()[1], dtype=np.uint8, count=m * w, offset=k.offset * w).reshape(m, w)
    um = np.zeros(m, dtype=np.uint8)
    for bit in range(6):
        um |= (out.column(f"b{bit}_max").to_numpy().astype(np.uint8) << bit).astype(np.uint8)
    return uk, um


def pair_category(masks: np.ndarray) -> np.ndarray:
    """Exclusive category of a pair from its OR-ed mask: 0 authored, 1 zero-only, 2 counterfeit
    (exact) without A or Z, 3 decorated only, 4 long tail only."""
    cat = np.full(len(masks), 4, dtype=np.uint8)
    cat[(masks & D) != 0] = 3
    cat[(masks & C) != 0] = 2
    cat[(masks & Z) != 0] = 1
    cat[(masks & A) != 0] = 0
    return cat


def sender_counts(unique_keys: np.ndarray, unique_masks: np.ndarray) -> np.ndarray:
    """Per sender, the number of distinct recipients in each of the five pair categories.

    Returns an (n_senders, 5) uint32 matrix (columns: authored, zero-only, counterfeit, decorated,
    long tail). Senders are not returned: the statistics need the counts only.
    """
    import pyarrow as pa

    m = len(unique_masks)
    if m == 0:
        return np.zeros((0, 5), dtype=np.uint32)
    cat = pair_category(unique_masks)
    senders = np.ascontiguousarray(unique_keys[:, :20])
    fsb = pa.FixedSizeBinaryArray.from_buffers(pa.binary(20), m, [None, pa.py_buffer(senders)])
    cols = {"s": fsb}
    aggs = []
    for c in range(5):
        cols[f"c{c}"] = pa.array((cat == c).astype(np.uint32))
        aggs.append((f"c{c}", "sum"))
    out = pa.table(cols).group_by("s", use_threads=False).aggregate(aggs)
    return np.stack([out.column(f"c{c}_sum").to_numpy().astype(np.uint32) for c in range(5)], axis=1)


# ================================================================================================
# Pass 1: scan one logs file into partition files
# ================================================================================================
def scan_logs_file(lp: str, registry_arr, exact_arr, decorated_arr, parts_dir: str,
                   n_partitions: int = N_PARTITIONS, batch_rows: int = BATCH_ROWS,
                   systemic_bytes: int = SYSTEMIC_ZERO_BYTES) -> dict:
    """Classify one logs.parquet and append its de-duplicated pairs to the partition files.

    Side effect: appends to `<parts_dir>/p<partition>/<pid>.bin` (one file per worker process, so
    appends never interleave). Returns the row counts needed for validation. Raises on malformed
    fields (see module docstring).
    """
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    st = {"rows": 0, "nonempty_data": 0, "erc20": 0, "dirty_topics": 0,
          "class_rows": np.zeros(N_MASKS, dtype=np.int64),
          "systemic_rows": np.zeros(N_MASKS, dtype=np.int64),
          "self_rows": np.zeros(N_MASKS, dtype=np.int64),
          "z_nonsystemic": 0, "records_written": 0}
    pid_tag = os.getpid()
    pf = pq.ParquetFile(lp)
    for b in pf.iter_batches(batch_size=batch_rows, columns=SCAN_COLUMNS):
        data = b.column("data")
        st["rows"] += b.num_rows
        st["nonempty_data"] += pc.sum(pc.not_equal(data, "0x")).as_py() or 0
        erc20 = pc.and_(pc.equal(pc.utf8_length(data), ERC20_DATA_HEXLEN),
                        pc.and_(pc.is_valid(b.column("topic1")), pc.is_valid(b.column("topic2"))))
        sub = b.filter(erc20)
        n = sub.num_rows
        if not n:
            continue
        st["erc20"] += n
        fixed_width_matrix(sub.column("address"), ADDRESS_HEXLEN)       # width check only
        addr = pc.utf8_lower(sub.column("address"))
        mask = class_masks(
            pc.is_in(addr, value_set=registry_arr).to_numpy(zero_copy_only=False),
            pc.is_in(addr, value_set=exact_arr).to_numpy(zero_copy_only=False),
            pc.is_in(addr, value_set=decorated_arr).to_numpy(zero_copy_only=False),
            pc.equal(sub.column("data"), ZERO_DATA).to_numpy(zero_copy_only=False))
        s20, d1 = topic_addresses(sub.column("topic1"))
        r20, d2 = topic_addresses(sub.column("topic2"))
        st["dirty_topics"] += d1 + d2
        st["class_rows"] += np.bincount(mask, minlength=N_MASKS)
        sysm = systemic(s20, systemic_bytes) | systemic(r20, systemic_bytes)
        st["systemic_rows"] += np.bincount(mask[sysm], minlength=N_MASKS)
        st["z_nonsystemic"] += int(np.count_nonzero((mask == Z) & ~sysm))
        selfp = (s20 == r20).all(axis=1) & ~sysm
        st["self_rows"] += np.bincount(mask[selfp], minlength=N_MASKS)
        keep = ~(sysm | selfp)
        if not keep.any():
            continue
        uk, um = dedupe(np.concatenate([s20[keep], r20[keep]], axis=1), mask[keep])
        st["records_written"] += write_partitions(uk, um, parts_dir, n_partitions, pid_tag)
    return st


def write_partitions(keys: np.ndarray, masks: np.ndarray, parts_dir: str, n_partitions: int,
                     tag: int) -> int:
    """Append (key, mask) records to their sender's partition file. Returns records written."""
    m = len(masks)
    rec = np.empty((m, REC_BYTES), dtype=np.uint8)
    rec[:, :KEY_BYTES] = keys
    rec[:, KEY_BYTES] = masks
    pid = partition_ids(keys[:, :20], n_partitions)
    order = np.argsort(pid, kind="stable")
    rec, pid = rec[order], pid[order]
    present, starts = np.unique(pid, return_index=True)
    ends = np.append(starts[1:], m)
    for p, lo, hi in zip(present.tolist(), starts.tolist(), ends.tolist()):
        d = Path(parts_dir) / f"p{p:04d}"
        d.mkdir(parents=True, exist_ok=True)
        with open(d / f"{tag}.bin", "ab") as fh:
            fh.write(rec[lo:hi].tobytes())
    return m


# ================================================================================================
# Pass 2: merge one partition
# ================================================================================================
def merge_partition(part_dir: str) -> dict:
    """OR the masks of every pair in one partition and aggregate per sender.

    Returns the pair-mask histogram, the number of senders, of active senders (>= 1 authored
    recipient), and the (authored, zero-only, counterfeit) counts of every sender that has a
    forged-only recipient. Raises if a file is not a whole number of records.
    """
    chunks = []
    for f in sorted(Path(part_dir).glob("*.bin")):
        raw = np.fromfile(f, dtype=np.uint8)
        if raw.size % REC_BYTES:
            raise ValueError(f"{f} holds {raw.size} bytes, not a multiple of {REC_BYTES}")
        chunks.append(raw.reshape(-1, REC_BYTES))
    if not chunks:
        return {"mask_hist": np.zeros(N_MASKS, dtype=np.int64), "senders": 0, "active": 0,
                "affected": np.zeros((0, 3), dtype=np.uint32), "records_read": 0}
    rec = np.concatenate(chunks) if len(chunks) > 1 else chunks[0]
    uk, um = dedupe(rec[:, :KEY_BYTES], rec[:, KEY_BYTES])
    sc = sender_counts(uk, um)
    forged = (sc[:, 1] + sc[:, 2]) > 0
    return {"mask_hist": np.bincount(um, minlength=N_MASKS).astype(np.int64),
            "senders": int(len(sc)), "active": int(np.count_nonzero(sc[:, 0] > 0)),
            "affected": sc[forged][:, :3].copy(), "records_read": int(len(rec))}


# ================================================================================================
# Statistics (pure)
# ================================================================================================
def _share(num: int, den: int):
    return None if den == 0 else num / den


def summarise(mask_hist: np.ndarray, senders: int, active: int, affected: np.ndarray) -> dict:
    """Turn the merged counts into the reported statistics. Pure; no I/O.

    mask_hist[m] = number of distinct directed pairs whose OR-ed mask is m (m in 0..63).
    affected = (k, 3) counts (authored, zero-only, counterfeit) for senders with a forged-only
    recipient. A share with an empty denominator is None, never 0.
    """
    masks = np.arange(N_MASKS)
    h = np.asarray(mask_hist, dtype=np.int64)
    has = lambda bit: (masks & bit) != 0                                   # noqa: E731
    pairs_all = int(h.sum())
    pairs_A = int(h[has(A)].sum())
    zero_only = int(h[has(Z) & ~has(A)].sum())
    forged_only = int(h[(has(Z) | has(C)) & ~has(A)].sum())
    cf_only = forged_only - zero_only
    in_allow = int(h[has(A) | has(Z)].sum())
    in_symbol = int(h[has(A) | has(Z) | has(C)].sum())
    decorated_only = int(h[has(D) & ~(has(A) | has(Z) | has(C))].sum())
    tail_only = pairs_all - in_symbol - decorated_only
    pairs = {
        "distinct_directed_pairs": pairs_all,
        "with_authored_record": pairs_A,
        "zero_only": zero_only,
        "counterfeit_only_no_zero": cf_only,
        "forged_only": forged_only,
        "decorated_only": decorated_only,
        "long_tail_only": tail_only,
        "allowlist_view": {"pairs": in_allow, "forged_only": zero_only,
                           "forged_only_share": _share(zero_only, in_allow)},
        "symbol_view": {"pairs": in_symbol, "forged_only": forged_only,
                        "forged_only_share": _share(forged_only, in_symbol)},
        "raw_view": {"pairs": pairs_all, "forged_only": forged_only,
                     "forged_only_share": _share(forged_only, pairs_all)},
    }
    a = affected[:, 0].astype(np.int64)
    fz = affected[:, 1].astype(np.int64)
    f = fz + affected[:, 2].astype(np.int64)
    act = a > 0
    out_s = {
        "senders_with_any_pair": int(senders),
        "active_senders": int(active),
        "active_with_forged_only_recipient": int(np.count_nonzero(act)),
        "active_with_zero_only_recipient": int(np.count_nonzero(act & (fz > 0))),
        "active_forged_at_least_authored": int(np.count_nonzero(act & (f >= a))),
        "inactive_with_forged_only_recipient": int(np.count_nonzero(~act)),
    }
    out_s["share_active_with_forged_only_recipient"] = _share(
        out_s["active_with_forged_only_recipient"], out_s["active_senders"])
    out_s["share_active_with_zero_only_recipient"] = _share(
        out_s["active_with_zero_only_recipient"], out_s["active_senders"])
    out_s["share_active_forged_at_least_authored"] = _share(
        out_s["active_forged_at_least_authored"], out_s["active_senders"])
    if act.any():
        frac = f[act] / (a[act] + f[act])
        qs = np.quantile(frac, [0.10, 0.25, 0.50, 0.75, 0.90])
        out_s["forged_fraction_of_recipients_quantiles"] = {
            "among": "active senders with a forged-only recipient",
            "p10": float(qs[0]), "p25": float(qs[1]), "p50": float(qs[2]),
            "p75": float(qs[3]), "p90": float(qs[4])}
    else:
        out_s["forged_fraction_of_recipients_quantiles"] = None
    pair_share = pairs["symbol_view"]["forged_only_share"]
    sender_share = out_s["share_active_with_forged_only_recipient"]
    if pair_share is None or sender_share is None:
        reading = "undefined (empty denominator)"
    elif pair_share >= 0.05 or sender_share >= 0.10:
        reading = "large"
    elif pair_share < 0.01 and sender_share < 0.02:
        reading = "negligible"
    else:
        reading = "intermediate"
    return {"pairs": pairs, "senders": out_s, "reading": reading}


# ================================================================================================
# Orchestration
# ================================================================================================
def load_token_sets(chain: str, results_dir: Path) -> tuple[list[str], list[str], list[str]]:
    """Registry, exact-impersonator and decorated-impersonator addresses, lower-case with 0x.

    Raises if the sets overlap or the impersonator file is missing: a chain without the file would
    otherwise be scanned as if it had no counterfeit tokens. A chain of NO_IMPERSONATOR_LIST gets
    empty impersonator sets, and raises if a file exists for it.
    """
    from src.registry import load_token_registry

    registry = sorted("0x" + a for a in load_token_registry(chain, registry_config(chain))
                      .legit_addresses)
    if not registry:
        raise RuntimeError(f"no registry tokens for {chain}")
    fp = results_dir / f"{chain}_fake_tokens.csv"
    if chain in NO_IMPERSONATOR_LIST:
        if fp.exists():
            raise RuntimeError(f"{fp} exists, but {chain} is declared without an impersonator list")
        return registry, [], []
    if not fp.exists():
        raise FileNotFoundError(f"{fp} is missing; run the fake-token sweep first")
    exact, decorated = [], []
    with open(fp, newline="") as fh:
        for row in csv.DictReader(fh):
            (exact if row["match"] == "exact" else decorated).append(row["address"].lower())
    exact, decorated = sorted(set(exact)), sorted(set(decorated))
    sets = [set(registry), set(exact), set(decorated)]
    if sets[0] & sets[1] or sets[0] & sets[2] or sets[1] & sets[2]:
        raise RuntimeError("registry, exact and decorated token sets overlap")
    return registry, exact, decorated


def completed_logs(chain_dir: Path) -> tuple[list[str], list[str]]:
    """(logs.parquet paths of completed chunks, names of chunks skipped as incomplete)."""
    done, skipped = [], []
    for cd in chunk_dirs(chain_dir):
        if (cd / "logs.parquet").exists() and (cd / "_DONE").exists():
            done.append(str(cd / "logs.parquet"))
        else:
            skipped.append(cd.name)
    return done, skipped


_G: dict = {}


def _scan_init(registry, exact, decorated, parts_dir, n_partitions, batch_rows, systemic_bytes):
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)
    _G.update(reg=pa.array(registry, pa.string()), exact=pa.array(exact, pa.string()),
              dec=pa.array(decorated, pa.string()), parts=parts_dir, P=n_partitions, B=batch_rows,
              sys=systemic_bytes)


def _scan_work(lp: str) -> dict:
    return scan_logs_file(lp, _G["reg"], _G["exact"], _G["dec"], _G["parts"], _G["P"], _G["B"],
                          _G["sys"])


def _merge_init():
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)


def run(chain: str, chain_dir: Path, results_dir: Path, parts_dir: Path, workers: int,
        limit_chunks: int | None = None, n_partitions: int = N_PARTITIONS,
        batch_rows: int = BATCH_ROWS, keep_parts: bool = False,
        systemic_bytes: int = SYSTEMIC_ZERO_BYTES) -> dict:
    """Both passes for one chain. Returns the result dictionary (also see `main`)."""
    t0 = time.time()
    registry, exact, decorated = load_token_sets(chain, results_dir)
    logs, skipped = completed_logs(chain_dir)
    if not logs:
        raise RuntimeError(f"no completed chunk under {chain_dir}")
    if limit_chunks is not None:
        logs = logs[:limit_chunks]
    if parts_dir.exists() and any(parts_dir.iterdir()):
        raise RuntimeError(f"{parts_dir} is not empty; remove it or choose another run directory")
    parts_dir.mkdir(parents=True, exist_ok=True)

    tot = None
    with ProcessPoolExecutor(max_workers=workers, initializer=_scan_init,
                             initargs=(registry, exact, decorated, str(parts_dir), n_partitions,
                                       batch_rows, systemic_bytes)) as ex:
        for i, st in enumerate(ex.map(_scan_work, logs), 1):
            if tot is None:
                tot = st
            else:
                for k, v in st.items():
                    tot[k] = tot[k] + v
            if i % 10 == 0 or i == len(logs):
                print(f"  pass 1: {i}/{len(logs)} chunks, {tot['erc20']:,} ERC-20 rows, "
                      f"{tot['records_written']:,} records, {time.time() - t0:.0f}s", flush=True)
    t1 = time.time()

    part_dirs = sorted(str(p) for p in parts_dir.glob("p*") if p.is_dir())
    hist = np.zeros(N_MASKS, dtype=np.int64)
    senders = active = records_read = 0
    affected = []
    with ProcessPoolExecutor(max_workers=workers, initializer=_merge_init) as ex:
        for i, res in enumerate(ex.map(merge_partition, part_dirs), 1):
            hist += res["mask_hist"]
            senders += res["senders"]
            active += res["active"]
            records_read += res["records_read"]
            affected.append(res["affected"])
            if i % 32 == 0 or i == len(part_dirs):
                print(f"  pass 2: {i}/{len(part_dirs)} partitions, {int(hist.sum()):,} pairs, "
                      f"{time.time() - t1:.0f}s", flush=True)
    if records_read != tot["records_written"]:
        raise RuntimeError(f"pass 2 read {records_read:,} records but pass 1 wrote "
                           f"{tot['records_written']:,}")
    affected = np.concatenate(affected) if affected else np.zeros((0, 3), dtype=np.uint32)
    stats = summarise(hist, senders, active, affected)
    if not keep_parts:
        shutil.rmtree(parts_dir)

    def by_class(v):
        return {BIT_NAMES[b]: int(v[b]) for b in BIT_NAMES}

    return {
        "chain": chain,
        "purpose": "share of the ERC-20 counterparty graph supported only by records that anyone "
                   "could have written (theory_test.tex v3, prediction P3)",
        "definitions": {"bits": {str(b): n for b, n in BIT_NAMES.items()},
                        "forged_only": "pair with a Z or C bit and no A bit",
                        "systemic": f"first {systemic_bytes} address bytes zero",
                        "active_sender": "sender with >= 1 authored recipient"},
        "readings_fixed_in_advance": READINGS,
        "rows": {"log_rows": int(tot["rows"]), "nonempty_data": int(tot["nonempty_data"]),
                 "erc20": int(tot["erc20"]), "dirty_topics": int(tot["dirty_topics"]),
                 "by_class": by_class(tot["class_rows"]),
                 "dropped_systemic_by_class": by_class(tot["systemic_rows"]),
                 "dropped_self_pair_by_class": by_class(tot["self_rows"]),
                 "zero_registry_nonsystemic": int(tot["z_nonsystemic"]),
                 "pair_records_written": int(tot["records_written"])},
        "pair_mask_histogram": {str(m): int(hist[m]) for m in range(N_MASKS) if hist[m]},
        **stats,
        "token_sets": {"registry": registry, "exact_impersonators": len(exact),
                       "decorated_impersonators": len(decorated)},
        "scope": {"chunks_scanned": len(logs), "chunks_skipped_incomplete": skipped,
                  "limit_chunks": limit_chunks, "partitions": n_partitions,
                  "batch_rows": batch_rows, "workers": workers,
                  "systemic_bytes": systemic_bytes},
        "wall_seconds": {"pass1": round(t1 - t0, 1), "pass2": round(time.time() - t1, 1),
                         "total": round(time.time() - t0, 1)},
    }


def validate(result: dict, results_dir: Path) -> dict:
    """Compare two row counts with the published detection summary. Returns the validation block;
    `ok` is False on any mismatch."""
    fp = results_dir / f"{result['chain']}_detection.json"
    if not fp.exists():
        return {"ok": False, "reason": f"{fp.name} missing: nothing to validate against"}
    pub = json.loads(fp.read_text())
    v1 = (result["rows"]["nonempty_data"], pub.get("total_erc20_transfers"))
    out = {"against": fp.name,
           "V1_total_erc20": {"this_run": v1[0], "published": v1[1], "match": v1[0] == v1[1]}}
    if result.get("scope", {}).get("systemic_bytes", SYSTEMIC_ZERO_BYTES) != SYSTEMIC_ZERO_BYTES:
        out["V2_zero_registry_nonsystemic"] = {
            "match": None, "reason": "not applicable: the published count uses the inherited "
                                     "systemic rule"}
        out["ok"] = v1[0] == v1[1]
        return out
    v2 = (result["rows"]["zero_registry_nonsystemic"], pub.get("ztt_candidates"))
    out["V2_zero_registry_nonsystemic"] = {"this_run": v2[0], "published": v2[1],
                                           "match": v2[0] == v2[1]}
    out["ok"] = v1[0] == v1[1] and v2[0] == v2[1]
    return out


def manifest(script: Path, chain_dir: Path, n_logs: int) -> dict:
    try:
        head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
    except Exception as exc:                      # recorded, not hidden
        head = f"unavailable: {exc}"
    return {"script": str(script.relative_to(REPO)),
            "script_sha256": hashlib.sha256(script.read_bytes()).hexdigest(),
            "git_head": head, "git_note": "the script itself is untracked at the time of the run",
            "chain_dir": str(chain_dir), "logs_files": n_logs,
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python": sys.version.split()[0], "numpy": np.__version__}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--chain-dir", default=None)
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(Path(__file__).resolve().parents[1] / "results"))
    ap.add_argument("--runs-dir", default="/Volumes/Crucial X9/forged_edges_runs",
                    help="scratch for partition files; must be on the external drive")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None,
                    help="pilot: scan only the first N chunks; the artefact is named _PILOT")
    ap.add_argument("--keep-parts", action="store_true")
    ap.add_argument("--systemic-bytes", type=int, default=SYSTEMIC_ZERO_BYTES,
                    help="leading zero bytes that make an address systemic (default: the "
                         "pipeline's 3; 20 drops only the zero address)")
    a = ap.parse_args(argv)
    if a.workers < 1 or a.workers > DEFAULT_WORKERS:
        raise SystemExit(f"--workers must be between 1 and {DEFAULT_WORKERS}")

    chain_dir = Path(a.chain_dir) if a.chain_dir else REPO / "data" / "raw" / "hypersync" / a.chain
    results_dir, out_dir = Path(a.results_dir), Path(a.out_dir)
    if not 1 <= a.systemic_bytes <= 20:
        raise SystemExit("--systemic-bytes must be between 1 and 20")
    suffix = "" if a.systemic_bytes == SYSTEMIC_ZERO_BYTES else f"_sys{a.systemic_bytes}"
    parts_dir = Path(a.runs_dir) / a.chain / (("pilot_parts" if a.limit_chunks else "parts")
                                              + suffix)
    pilot = a.limit_chunks is not None

    logs, _ = completed_logs(chain_dir)
    if not pilot:
        pub = results_dir / f"{a.chain}_detection.json"
        rows = json.loads(pub.read_text()).get("total_erc20_transfers", 0) if pub.exists() else 0
        need = rows * MIN_FREE_BYTES_PER_ROW
        Path(a.runs_dir).mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(a.runs_dir).free
        if need and free < need * 1.2:
            raise SystemExit(f"need about {need / 1e9:.0f} GB of scratch in the worst case, "
                             f"{free / 1e9:.0f} GB free under {a.runs_dir}")

    res = run(a.chain, chain_dir, results_dir, parts_dir, a.workers, a.limit_chunks,
              keep_parts=a.keep_parts, systemic_bytes=a.systemic_bytes)
    res["manifest"] = manifest(Path(__file__).resolve(), chain_dir,
                               res["scope"]["chunks_scanned"])
    if pilot:
        res["validation"] = {"ok": None, "reason": "pilot: counts are partial by design"}
        name = f"edge_provenance_{a.chain}{suffix}_PILOT.json"
    else:
        res["validation"] = validate(res, results_dir)
        name = (f"edge_provenance_{a.chain}{suffix}.json" if res["validation"]["ok"]
                else f"edge_provenance_{a.chain}{suffix}_VALIDATION_FAILED.json")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / name).write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps({"artefact": name, "reading": res["reading"],
                      "pairs": res["pairs"]["symbol_view"], "validation": res["validation"],
                      "wall_seconds": res["wall_seconds"]}, indent=2))
    return 0 if (pilot or res["validation"]["ok"]) else 2


if __name__ == "__main__":
    sys.exit(main())
