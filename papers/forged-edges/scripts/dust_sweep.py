#!/usr/bin/env python3
"""Dust sweep for the forged-edges topic: how much of the FILTERED ERC-20 counterparty graph a
value floor decides, and how much of it known poisoning addresses wrote.

Research goal
-------------
`edge_provenance.py` measured the records anyone can write (zero value, counterfeit emitter). A
pipeline that drops those is left with *authored* records: positive value on a registry token. An
authored record proves something about its SENDER only; for
the RECIPIENT it is evidence that costs the sender its value ("for sale at the threshold"). This
script measures that remaining class on complete histories:

  * for every distinct directed pair (s, r), the largest single authored transfer in USD;
  * for each floor of 10^-3 ... 10^3 USD, the pairs that never reach it (sub-floor-only pairs);
  * where those pairs come from (fan-out of their senders) and whom they reach (recipients whose
    inbound counterparties are partly or wholly sub-floor);
  * how many of them run from a labelled poisoning lookalike to its victim.

Two valuations
--------------
    stable   stablecoins only, one unit = 1 USD. No price assumption. PRIMARY.
    valued   stablecoins plus tokens with a fixed reference price (registry.REFERENCE_PRICE).
             ETH moved by more than a factor of three over the corpus, so a pair near a floor can
             sit one decade off; this view is a sensitivity check, never the headline.
Registry tokens without a reference price are counted but not valued.

Levels are exact: a transfer meets floor 10^e USD iff value >= ceil(10^e * 10^decimals / price),
compared as 256-bit integers. No floating point touches a comparison.

Readings fixed BEFORE the first full run (2026-11-16). Reading aids of mine, not tests:
    primary floor  1 USD, stable view (my choice: one unit of the stablecoin)
    large          sub-floor-only share of pairs >= 5%, OR >= 10% of active recipients (those with
                   an inbound sender at or above the floor) have a sub-floor-only inbound sender
    negligible     pair share < 1% AND recipient share < 2%
    intermediate   otherwise
WHAT THE READING MEANS: how much of the filtered graph an analyst's value floor decides. It is NOT
a measure of attack. Small payments are ordinary on a rollup. The adversarial part is bounded from
below by the labelled intersection, which carries no reading because no threshold for it could be
justified in advance.

Assumptions and what could invalidate the result
------------------------------------------------
* Authored means registry token and value > 0; conformance of each token (an assumption of the model) is
  assumed, not tested here.
* The labelled set is the lookalike/victim pairs of the existing zero-value and counterfeit-token
  candidates. A lookalike that used ONLY dust is not in it, so the intersection is a lower bound
  on dust poisoning, possibly a loose one.
* The labels are CANDIDATES of the published 4/4 rule, not ground truth. A spot check of raw rows
  found a bridge aggregator's router among the counterfeit-token "lookalikes", and 156 lookalike
  addresses on Arbitrum carry more than a thousand victims each (imitating one popular counterparty
  does that legitimately, but so would a mislabelled service). `--strict-labels` therefore repeats
  the intersection with zero-value candidates only and with lookalikes of at most
  STRICT_MAX_VICTIMS victims. The strict figure is the conservative lower bound.
* Whole history, no time order. Systemic addresses and self-pairs are dropped as in
  `edge_provenance.py` (that test found the rule immaterial).

Architecture
------------
Pass 1 (per chunk): select authored rows, compute both levels, de-duplicate pairs per batch keeping
the maximum level, append 42-byte records to sender partitions. Pass 2 (per sender partition): final
maximum per pair; pair histograms; labelled matches; sender fan-out; re-emit 22-byte records to
recipient partitions. Pass 3 (per recipient partition): recipient statistics.

Validation built in (full runs; a mismatch exits non-zero and marks the artefact):
    V1  authored rows   == edge_provenance_<chain>.json : rows.by_class.A_authored
    V2  distinct pairs  == edge_provenance_<chain>.json : pairs.with_authored_record
    V3  pairs re-emitted to recipients == pairs; per-view recipient totals == per-view pair totals

Failure modes (all loud): registry token without cached decimals; no label file at all; malformed
field widths (inherited); partition file of the wrong size; too little scratch; any validation
mismatch.

Complexity: O(rows) time; memory O(batch) in pass 1 and O(largest partition) after.
Dependencies: numpy, pyarrow, `edge_provenance.py` (decoding helpers; its file is deliberately not
edited so that the hash recorded in its artefacts stays valid, which is why the 10-line partition
writer is repeated here), `analysis/src/registry.py`. No network.
Limitations and next steps: a dust-poisoning detector proper (lookalike of a counterparty among
sub-floor inbound senders) would replace the lower bound by a measurement.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from fractions import Fraction
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import edge_provenance as ep  # noqa: E402  (also puts <repo>/analysis on sys.path)

from src.dataio import ERC20_DATA_HEXLEN, ZERO_DATA  # noqa: E402

REPO = ep.REPO
THRESHOLD_EXPONENTS = (-3, -2, -1, 0, 1, 2, 3)      # floors of 10^e USD
K = len(THRESHOLD_EXPONENTS)
N_STORED = K + 2                                    # 0 = no record in this view, 1..K+1 = met+1
PRIMARY_EXPONENT = 0
FANOUT_EDGES = (1, 2, 10, 100, 1000)                # classes: 0 | 1 | 2-9 | 10-99 | 100-999 | >=1000
FANOUT_NAMES = ("none", "1", "2-9", "10-99", "100-999", ">=1000")
BROADCAST_MIN = 100
VIEWS = ("valued", "stable")
DATA_HEXLEN = ERC20_DATA_HEXLEN
REC_BYTES = ep.KEY_BYTES + 2                        # pair key + two levels
RREC_BYTES = 20 + 2                                 # recipient + two levels
LABEL_FILES = ("ztt_candidates", "ftt_candidates", "ftt_inbound_candidates")
# the detection summary that states how many candidates each label file should hold
STRICT_LABEL_FILES = ("ztt_candidates",)
STRICT_MAX_VICTIMS = 9
LABEL_SUMMARIES = {"ztt_candidates": "detection", "ftt_candidates": "ftt_detection",
                   "ftt_inbound_candidates": "ftt_inbound_detection"}
DECIMALS_CACHE = REPO / "analysis" / "config" / "token_decimals.json"
WORD_MASK = (1 << 64) - 1

READINGS = {
    "fixed_on": "2026-11-16, before the first full run",
    "primary": "floor 1 USD, stable view",
    "large": "sub-floor-only pair share >= 0.05 OR share of active recipients with a "
             "sub-floor-only inbound sender >= 0.10",
    "negligible": "pair share < 0.01 AND recipient share < 0.02",
    "intermediate": "otherwise",
    "meaning": "how much of the filtered graph a value floor decides; not a measure of attack",
}


# ================================================================================================
# Valuation (pure)
# ================================================================================================
def load_valuation(chain: str) -> list[dict]:
    """Registry tokens of a chain with decimals and price, sorted by address.

    Each entry: address (0x, lower case), symbol, decimals, price (Fraction or None), stable.
    Decimals come from the on-disk cache only; a token missing there raises, because a guessed
    scale would move every level of that token by orders of magnitude.
    """
    from src.registry import REFERENCE_PRICE, STABLE_SYMBOLS, load_token_registry

    reg = load_token_registry(chain)
    cache = json.loads(DECIMALS_CACHE.read_text()).get(chain, {})
    out = []
    for a in sorted(reg.legit_addresses):
        addr = "0x" + a
        sym = (reg.token_info[a].symbol or "?").upper()
        if addr not in cache:
            raise RuntimeError(f"no cached decimals for {sym} {addr} on {chain}")
        stable = sym in STABLE_SYMBOLS
        ref = REFERENCE_PRICE.get(sym)
        price = Fraction(1) if stable else (Fraction(str(ref)) if ref else None)
        out.append({"address": addr, "symbol": sym, "decimals": int(cache[addr]),
                    "price": price, "stable": stable})
    if not out:
        raise RuntimeError(f"no registry tokens for {chain}")
    return out


def threshold_units(decimals: int, price: Fraction, exponent: int) -> int:
    """Smallest raw token amount worth at least 10^exponent USD. Exact integer arithmetic."""
    if price <= 0:
        raise ValueError("price must be positive")
    return math.ceil(Fraction(10) ** exponent * 10 ** decimals / price)


def int_to_words(x: int) -> list[int]:
    """A non-negative integer below 2^256 as four 64-bit words, most significant first."""
    if not 0 <= x < 1 << 256:
        raise ValueError("value out of the uint256 range")
    return [(x >> s) & WORD_MASK for s in (192, 128, 64, 0)]


def threshold_table(tokens: list[dict]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """(thr, priced, stable): thr[token, k] is the floor in raw units as four words; unpriced
    tokens get the maximum so that they meet no floor (their level is masked out anyway)."""
    thr = np.full((len(tokens), K, 4), WORD_MASK, dtype=np.uint64)
    priced = np.zeros(len(tokens), dtype=bool)
    stable = np.zeros(len(tokens), dtype=bool)
    for i, t in enumerate(tokens):
        stable[i] = t["stable"]
        if t["price"] is None:
            continue
        priced[i] = True
        for k, e in enumerate(THRESHOLD_EXPONENTS):
            thr[i, k] = int_to_words(threshold_units(t["decimals"], t["price"], e))
    return thr, priced, stable


def value_words(data_arr) -> np.ndarray:
    """ERC-20 `data` fields (0x + 64 hex) as (n, 4) uint64 words, most significant first."""
    mat = ep.fixed_width_matrix(data_arr, DATA_HEXLEN)
    if len(mat) and not (np.all(mat[:, 0] == ord("0")) and np.all(mat[:, 1] == ord("x"))):
        raise ValueError("data field without 0x prefix")
    raw = np.ascontiguousarray(ep.hex_to_bytes(mat[:, 2:]))
    return raw.view(">u8").astype(np.uint64)


def ge_words(v: np.ndarray, t: np.ndarray) -> np.ndarray:
    """Element-wise v >= t for 256-bit integers held as (n, 4) words, most significant first."""
    gt, eq = v > t, v == t
    return gt[:, 0] | (eq[:, 0] & (gt[:, 1] | (eq[:, 1] & (gt[:, 2] | (eq[:, 2] & (gt[:, 3]
                                                                                    | eq[:, 3]))))))


def record_levels(words: np.ndarray, token_idx: np.ndarray, thr: np.ndarray, priced: np.ndarray,
                  stable: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Stored levels (valued, stable) of each record: floors met + 1, or 0 where the token is not
    part of the view."""
    met = np.zeros(len(token_idx), dtype=np.uint8)
    for k in range(K):
        met += ge_words(words, thr[token_idx, k])
    stored = met + 1
    return (np.where(priced[token_idx], stored, 0).astype(np.uint8),
            np.where(stable[token_idx], stored, 0).astype(np.uint8))


def _fsb(mat: np.ndarray):
    import pyarrow as pa
    mat = np.ascontiguousarray(mat)
    return pa.FixedSizeBinaryArray.from_buffers(pa.binary(mat.shape[1]), len(mat),
                                                [None, pa.py_buffer(mat)])


def _fsb_to_matrix(arr, width: int) -> np.ndarray:
    arr = arr.combine_chunks() if hasattr(arr, "combine_chunks") else arr
    n = len(arr)
    return np.frombuffer(arr.buffers()[1], dtype=np.uint8, count=n * width,
                         offset=arr.offset * width).reshape(n, width)


def dedupe_max(keys: np.ndarray, la: np.ndarray, ls: np.ndarray):
    """Maximum of each level per identical key. Exact (keys compared on their bytes)."""
    import pyarrow as pa

    if len(la) == 0:
        return keys.reshape(0, keys.shape[1]), la[:0], ls[:0]
    out = pa.table({"k": _fsb(keys), "a": pa.array(la), "s": pa.array(ls)}).group_by(
        "k", use_threads=False).aggregate([("a", "max"), ("s", "max")])
    return (_fsb_to_matrix(out.column("k"), keys.shape[1]),
            out.column("a_max").to_numpy().astype(np.uint8),
            out.column("s_max").to_numpy().astype(np.uint8))


def group_level_counts(group_keys: np.ndarray, la: np.ndarray, ls: np.ndarray) -> np.ndarray:
    """Per group (sender or recipient), the number of pairs at each stored level 1..K+1.

    Returns (n_groups, 2, K+1) uint32: axis 1 is the view (valued, stable), axis 2 the level-1.
    """
    import pyarrow as pa

    if len(la) == 0:
        return np.zeros((0, 2, K + 1), dtype=np.uint32)
    cols, aggs = {"g": _fsb(group_keys)}, []
    for v, lev in enumerate((la, ls)):
        for j in range(1, K + 2):
            cols[f"v{v}_{j}"] = pa.array((lev == j).astype(np.uint32))
            aggs.append((f"v{v}_{j}", "sum"))
    out = pa.table(cols).group_by("g", use_threads=False).aggregate(aggs)
    res = np.zeros((out.num_rows, 2, K + 1), dtype=np.uint32)
    for v in range(2):
        for j in range(1, K + 2):
            res[:, v, j - 1] = out.column(f"v{v}_{j}_sum").to_numpy()
    return res


def sub_and_solid(counts: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """From per-group level counts (g, 2, K+1): sub[g, v, k] = pairs that never reach floor k,
    solid[g, v, k] = pairs that do."""
    cum = np.cumsum(counts.astype(np.int64), axis=2)
    sub = cum[:, :, :K]
    solid = cum[:, :, K:K + 1] - sub
    return sub, solid


# ================================================================================================
# Pass 1
# ================================================================================================
def append_records(rec: np.ndarray, pid: np.ndarray, parts_dir: str, tag: int) -> None:
    """Append fixed-width records to one file per partition and worker process."""
    order = np.argsort(pid, kind="stable")
    rec, pid = rec[order], pid[order]
    present, starts = np.unique(pid, return_index=True)
    ends = np.append(starts[1:], len(pid))
    for p, lo, hi in zip(present.tolist(), starts.tolist(), ends.tolist()):
        d = Path(parts_dir) / f"p{p:04d}"
        d.mkdir(parents=True, exist_ok=True)
        with open(d / f"{tag}.bin", "ab") as fh:
            fh.write(rec[lo:hi].tobytes())


def scan_logs_file(lp: str, registry_arr, thr, priced, stable, parts_dir: str,
                   n_partitions: int, batch_rows: int) -> dict:
    """Authored rows of one logs.parquet -> 42-byte (pair, level, level) records by sender
    partition. Returns row counts."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    st = {"authored_rows": 0, "kept_rows": 0, "records_written": 0,
          "rows_by_level": np.zeros((2, N_STORED), dtype=np.int64)}
    tag = os.getpid()
    for b in pq.ParquetFile(lp).iter_batches(batch_size=batch_rows, columns=ep.SCAN_COLUMNS):
        data = b.column("data")
        addr = pc.utf8_lower(b.column("address"))
        sel = pc.and_(
            pc.and_(pc.equal(pc.utf8_length(data), DATA_HEXLEN),
                    pc.and_(pc.is_valid(b.column("topic1")), pc.is_valid(b.column("topic2")))),
            pc.and_(pc.is_in(addr, value_set=registry_arr), pc.not_equal(data, ZERO_DATA)))
        sub = b.filter(sel)
        n = sub.num_rows
        if not n:
            continue
        st["authored_rows"] += n
        tok = pc.index_in(pc.utf8_lower(sub.column("address")),
                          value_set=registry_arr).to_numpy(zero_copy_only=False).astype(np.int64)
        la, ls = record_levels(value_words(sub.column("data")), tok, thr, priced, stable)
        s20, _ = ep.topic_addresses(sub.column("topic1"))
        r20, _ = ep.topic_addresses(sub.column("topic2"))
        sysm = ep.systemic(s20) | ep.systemic(r20)
        keep = ~(sysm | (s20 == r20).all(axis=1))
        if not keep.any():
            continue
        la, ls = la[keep], ls[keep]
        st["kept_rows"] += int(keep.sum())
        st["rows_by_level"][0] += np.bincount(la, minlength=N_STORED)
        st["rows_by_level"][1] += np.bincount(ls, minlength=N_STORED)
        uk, ua, us = dedupe_max(np.concatenate([s20[keep], r20[keep]], axis=1), la, ls)
        rec = np.empty((len(ua), REC_BYTES), dtype=np.uint8)
        rec[:, :ep.KEY_BYTES], rec[:, ep.KEY_BYTES], rec[:, ep.KEY_BYTES + 1] = uk, ua, us
        append_records(rec, ep.partition_ids(uk[:, :20], n_partitions), parts_dir, tag)
        st["records_written"] += len(ua)
    return st


# ================================================================================================
# Pass 2 and 3
# ================================================================================================
def _read_records(part_dir: str, width: int) -> np.ndarray:
    chunks = []
    for f in sorted(Path(part_dir).glob("*.bin")):
        raw = np.fromfile(f, dtype=np.uint8)
        if raw.size % width:
            raise ValueError(f"{f} holds {raw.size} bytes, not a multiple of {width}")
        chunks.append(raw.reshape(-1, width))
    if not chunks:
        return np.empty((0, width), dtype=np.uint8)
    return np.concatenate(chunks) if len(chunks) > 1 else chunks[0]


def fanout_tally(sub: np.ndarray, solid: np.ndarray) -> dict:
    """Sender-side tallies from sub/solid (g, 2, K): senders and sub-floor pairs per fan-out class,
    and the pure broadcasters (>= BROADCAST_MIN sub-floor recipients, none at or above the floor)."""
    senders = np.zeros((2, K, len(FANOUT_NAMES)), dtype=np.int64)
    pairs = np.zeros((2, K, len(FANOUT_NAMES)), dtype=np.int64)
    pure_n = np.zeros((2, K), dtype=np.int64)
    pure_pairs = np.zeros((2, K), dtype=np.int64)
    for v in range(2):
        for k in range(K):
            s = sub[:, v, k]
            cls = np.digitize(s, FANOUT_EDGES)
            senders[v, k] = np.bincount(cls, minlength=len(FANOUT_NAMES))
            pairs[v, k] = np.bincount(cls, weights=s, minlength=len(FANOUT_NAMES)).astype(np.int64)
            pure = (s >= BROADCAST_MIN) & (solid[:, v, k] == 0)
            pure_n[v, k] = int(np.count_nonzero(pure))
            pure_pairs[v, k] = int(s[pure].sum())
    return {"fan_senders": senders, "fan_pairs": pairs, "pure_n": pure_n, "pure_pairs": pure_pairs}


def merge_sender_partition(args) -> dict:
    """Final level per pair in one sender partition; histograms, labelled matches, sender fan-out;
    re-emits (recipient, level, level) records to the recipient partitions."""
    import pyarrow.compute as pc

    part_dir, label_file, rparts_dir, n_partitions = args
    rec = _read_records(part_dir, REC_BYTES)
    uk, la, ls = dedupe_max(rec[:, :ep.KEY_BYTES], rec[:, ep.KEY_BYTES], rec[:, ep.KEY_BYTES + 1])
    joint = np.bincount(la.astype(np.int64) * N_STORED + ls, minlength=N_STORED * N_STORED)
    lab_joint = np.zeros(N_STORED * N_STORED, dtype=np.int64)
    if label_file and Path(label_file).exists() and len(la):
        lab = np.fromfile(label_file, dtype=np.uint8)
        if lab.size % ep.KEY_BYTES:
            raise ValueError(f"{label_file} is not a whole number of {ep.KEY_BYTES}-byte keys")
        if lab.size:
            hit = pc.is_in(_fsb(uk), value_set=_fsb(lab.reshape(-1, ep.KEY_BYTES))).to_numpy(
                zero_copy_only=False)
            lab_joint = np.bincount((la.astype(np.int64) * N_STORED + ls)[hit],
                                    minlength=N_STORED * N_STORED)
    sub, solid = sub_and_solid(group_level_counts(uk[:, :20], la, ls))
    out = {"joint": joint.astype(np.int64), "lab_joint": lab_joint.astype(np.int64),
           "records_read": int(len(rec)), "pairs": int(len(la)), **fanout_tally(sub, solid)}
    if len(la):
        rrec = np.empty((len(la), RREC_BYTES), dtype=np.uint8)
        rrec[:, :20], rrec[:, 20], rrec[:, 21] = uk[:, 20:], la, ls
        append_records(rrec, ep.partition_ids(uk[:, 20:], n_partitions), rparts_dir, os.getpid())
    return out


def recipient_tally(sub: np.ndarray, solid: np.ndarray) -> np.ndarray:
    """(2, K, 5): recipients with any inbound pair in the view; active (>= 1 inbound sender at or
    above the floor); active with a sub-floor-only inbound sender; active with at least as many
    sub-floor-only as solid inbound senders; recipients reached ONLY by sub-floor-only senders."""
    out = np.zeros((2, K, 5), dtype=np.int64)
    for v in range(2):
        for k in range(K):
            s, a = sub[:, v, k], solid[:, v, k]
            act = a > 0
            out[v, k] = [np.count_nonzero((s + a) > 0), np.count_nonzero(act),
                         np.count_nonzero(act & (s > 0)), np.count_nonzero(act & (s >= a)),
                         np.count_nonzero(~act & (s > 0))]
    return out


def merge_recipient_partition(part_dir: str) -> dict:
    rec = _read_records(part_dir, RREC_BYTES)
    counts = group_level_counts(rec[:, :20], rec[:, 20], rec[:, 21])
    sub, solid = sub_and_solid(counts)
    return {"tally": recipient_tally(sub, solid), "records_read": int(len(rec)),
            "pairs_by_view": counts.sum(axis=(0, 2)).astype(np.int64)}


# ================================================================================================
# Labels
# ================================================================================================
def load_labelled_pairs(chain: str, results_dir: Path, files: tuple = LABEL_FILES,
                        max_victims: int | None = None) -> tuple[np.ndarray, dict]:
    """Distinct (lookalike, victim) keys from the existing poisoning candidates.

    `files` selects the candidate files. With `max_victims`, pairs whose lookalike has more
    distinct victims than that (counted over the selected files) are dropped and counted under
    `dropped_by_victim_count`.

    Returns ((m, 40) uint8, per-file record). Raises if no label file exists: an absent label set
    must not read as "no labelled dust".

    The detection pipeline writes a file with no header when it found no candidate. Such a file is
    accepted as zero pairs only if the matching detection summary says `poisoning_candidates: 0`;
    with a summary that says otherwise, or no summary, it raises, because an empty file is also
    what a truncated write looks like.
    """
    import pyarrow.csv as pacsv

    keys, sources = [], {}
    for name in files:
        fp = results_dir / f"{chain}_{name}.csv"
        if not fp.exists():
            sources[name] = "missing"
            continue
        if not fp.read_bytes()[:4096].strip():
            summary = results_dir / f"{chain}_{LABEL_SUMMARIES[name]}.json"
            declared = (json.loads(summary.read_text()).get("poisoning_candidates")
                        if summary.exists() else None)
            if declared != 0:
                raise RuntimeError(
                    f"{fp.name} is empty but {summary.name} "
                    f"{'is missing' if declared is None else f'declares {declared} candidates'}")
            sources[name] = "empty_file_confirmed_zero"
            continue
        tbl = pacsv.read_csv(fp, convert_options=pacsv.ConvertOptions(
            include_columns=["lookalike", "victim"]))
        tbl = tbl.group_by(["lookalike", "victim"], use_threads=False).aggregate([])
        if tbl.num_rows:
            k = np.concatenate([
                ep.hex_to_bytes(ep.fixed_width_matrix(tbl.column(c), ep.ADDRESS_HEXLEN)[:, 2:])
                for c in ("lookalike", "victim")], axis=1)
            keys.append(k)
        sources[name] = int(tbl.num_rows)
    if all(v == "missing" for v in sources.values()):
        raise FileNotFoundError(f"no poisoning candidate file for {chain} under {results_dir}")
    if not keys:
        return np.empty((0, ep.KEY_BYTES), dtype=np.uint8), sources
    allk = np.concatenate(keys)
    z = np.zeros(len(allk), dtype=np.uint8)
    uniq, _, _ = dedupe_max(allk, z, z)
    if max_victims is not None:
        import pyarrow as pa
        import pyarrow.compute as pc
        per = pa.table({"l": _fsb(uniq[:, :20])}).group_by("l", use_threads=False).aggregate(
            [([], "count_all")])
        busy = per.filter(pc.greater(per.column("count_all"), max_victims)).column("l")
        drop = pc.is_in(_fsb(uniq[:, :20]), value_set=busy).to_numpy(zero_copy_only=False)
        sources["dropped_by_victim_count"] = int(drop.sum())
        uniq = uniq[~drop]
    return uniq, sources


def write_label_partitions(keys: np.ndarray, labels_dir: Path, n_partitions: int) -> None:
    labels_dir.mkdir(parents=True, exist_ok=True)
    pid = ep.partition_ids(keys[:, :20], n_partitions)
    for p in np.unique(pid).tolist():
        (labels_dir / f"p{p:04d}.bin").write_bytes(np.ascontiguousarray(keys[pid == p]).tobytes())


# ================================================================================================
# Statistics (pure)
# ================================================================================================
def _share(num, den):
    return None if den == 0 else float(num) / float(den)


def _floor_name(k: int) -> str:
    return f"1e{THRESHOLD_EXPONENTS[k]}_usd"


def summarise(joint: np.ndarray, lab_joint: np.ndarray, fan: dict, rtally: np.ndarray) -> dict:
    """Reported statistics from the merged arrays. Pure; no I/O.

    joint[a, s] = pairs whose stored level is a in the valued view and s in the stable view
    (0 = no record in that view). A share with an empty denominator is None, never 0.
    """
    joint = np.asarray(joint, dtype=np.int64).reshape(N_STORED, N_STORED)
    lab = np.asarray(lab_joint, dtype=np.int64).reshape(N_STORED, N_STORED)
    out = {"authored_pairs": int(joint.sum()), "labelled_pairs_matched": int(lab.sum()),
           "pairs_unpriced_only": int(joint[0, 0]), "views": {}}
    for v, view in enumerate(VIEWS):
        marg = joint.sum(axis=1 - v)                 # pairs by stored level in this view
        lmarg = lab.sum(axis=1 - v)
        in_view, lab_in_view = int(marg[1:].sum()), int(lmarg[1:].sum())
        floors = {}
        for k in range(K):
            sub = int(marg[1:k + 2].sum())
            lsub = int(lmarg[1:k + 2].sum())
            any_r, act, act_sub, act_dom, only_sub = (int(x) for x in rtally[v, k])
            floors[_floor_name(k)] = {
                "sub_floor_only_pairs": sub,
                "sub_floor_only_share": _share(sub, in_view),
                "labelled_sub_floor_only_pairs": lsub,
                "labelled_share_of_sub_floor_only": _share(lsub, sub),
                "senders_by_fanout": {n: int(fan["fan_senders"][v, k, i])
                                      for i, n in enumerate(FANOUT_NAMES) if i},
                "pairs_by_sender_fanout": {n: int(fan["fan_pairs"][v, k, i])
                                           for i, n in enumerate(FANOUT_NAMES) if i},
                "share_of_pairs_from_fanout_100_plus": _share(
                    int(fan["fan_pairs"][v, k, 4:].sum()), sub),
                "pure_broadcasters": int(fan["pure_n"][v, k]),
                "pairs_from_pure_broadcasters": int(fan["pure_pairs"][v, k]),
                "share_of_pairs_from_pure_broadcasters": _share(int(fan["pure_pairs"][v, k]), sub),
                "recipients": {
                    "with_inbound_pair": any_r, "active": act,
                    "active_with_sub_floor_only_sender": act_sub,
                    "active_sub_floor_at_least_solid": act_dom,
                    "reached_only_by_sub_floor_senders": only_sub,
                    "share_active_with_sub_floor_only_sender": _share(act_sub, act),
                    "share_active_sub_floor_at_least_solid": _share(act_dom, act),
                    "share_reached_only_by_sub_floor_senders": _share(only_sub, any_r)},
            }
        out["views"][view] = {"pairs_in_view": in_view, "labelled_pairs_in_view": lab_in_view,
                              "pairs_by_level": {str(j): int(marg[j]) for j in range(N_STORED)},
                              "floors": floors}
    prim = out["views"]["stable"]["floors"][_floor_name(THRESHOLD_EXPONENTS.index(PRIMARY_EXPONENT))]
    ps, rs = prim["sub_floor_only_share"], prim["recipients"]["share_active_with_sub_floor_only_sender"]
    if ps is None or rs is None:
        out["reading"] = "undefined (empty denominator)"
    elif ps >= 0.05 or rs >= 0.10:
        out["reading"] = "large"
    elif ps < 0.01 and rs < 0.02:
        out["reading"] = "negligible"
    else:
        out["reading"] = "intermediate"
    return out


# ================================================================================================
# Orchestration
# ================================================================================================
_G: dict = {}


def _scan_init(registry, thr, priced, stable, parts_dir, n_partitions, batch_rows):
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)
    _G.update(reg=pa.array(registry, pa.string()), thr=thr, priced=priced, stable=stable,
              parts=parts_dir, P=n_partitions, B=batch_rows)


def _scan_work(lp: str) -> dict:
    return scan_logs_file(lp, _G["reg"], _G["thr"], _G["priced"], _G["stable"], _G["parts"],
                          _G["P"], _G["B"])


def _merge_init():
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)


def _add(acc, new):
    if acc is None:
        return dict(new)
    for key, val in new.items():
        acc[key] = acc[key] + val
    return acc


def run(chain: str, chain_dir: Path, results_dir: Path, scratch: Path, workers: int,
        limit_chunks: int | None = None, n_partitions: int = ep.N_PARTITIONS,
        batch_rows: int = ep.BATCH_ROWS, keep_scratch: bool = False,
        strict_labels: bool = False) -> dict:
    """All three passes for one chain. Returns the result dictionary."""
    t0 = time.time()
    tokens = load_valuation(chain)
    registry = [t["address"] for t in tokens]
    thr, priced, stable = threshold_table(tokens)
    logs, skipped = ep.completed_logs(chain_dir)
    if not logs:
        raise RuntimeError(f"no completed chunk under {chain_dir}")
    if limit_chunks is not None:
        logs = logs[:limit_chunks]
    if scratch.exists() and any(scratch.iterdir()):
        raise RuntimeError(f"{scratch} is not empty; remove it or choose another run directory")
    sparts, rparts, labels_dir = scratch / "by_sender", scratch / "by_recipient", scratch / "labels"
    for d in (sparts, rparts):
        d.mkdir(parents=True, exist_ok=True)
    label_files = STRICT_LABEL_FILES if strict_labels else LABEL_FILES
    label_cap = STRICT_MAX_VICTIMS if strict_labels else None
    label_keys, label_sources = load_labelled_pairs(chain, results_dir, label_files, label_cap)
    write_label_partitions(label_keys, labels_dir, n_partitions)
    t_lab = time.time()

    tot = None
    with ProcessPoolExecutor(max_workers=workers, initializer=_scan_init,
                             initargs=(registry, thr, priced, stable, str(sparts), n_partitions,
                                       batch_rows)) as ex:
        for i, st in enumerate(ex.map(_scan_work, logs), 1):
            tot = _add(tot, st)
            if i % 10 == 0 or i == len(logs):
                print(f"  pass 1: {i}/{len(logs)} chunks, {tot['authored_rows']:,} authored rows, "
                      f"{tot['records_written']:,} records, {time.time() - t0:.0f}s", flush=True)
    t1 = time.time()

    jobs = [(str(p), str(labels_dir / f"{p.name}.bin"), str(rparts), n_partitions)
            for p in sorted(sparts.glob("p*")) if p.is_dir()]
    acc = None
    with ProcessPoolExecutor(max_workers=workers, initializer=_merge_init) as ex:
        for res in ex.map(merge_sender_partition, jobs):
            acc = _add(acc, res)
    if acc is None:
        raise RuntimeError("no authored pair found; refusing to report shares of nothing")
    if acc["records_read"] != tot["records_written"]:
        raise RuntimeError(f"pass 2 read {acc['records_read']:,} records, pass 1 wrote "
                           f"{tot['records_written']:,}")
    t2 = time.time()
    print(f"  pass 2: {len(jobs)} partitions, {acc['pairs']:,} pairs, {t2 - t1:.0f}s", flush=True)

    racc = None
    with ProcessPoolExecutor(max_workers=workers, initializer=_merge_init) as ex:
        for res in ex.map(merge_recipient_partition,
                          [str(p) for p in sorted(rparts.glob("p*")) if p.is_dir()]):
            racc = _add(racc, res)
    t3 = time.time()
    print(f"  pass 3: {racc['records_read']:,} records, {t3 - t2:.0f}s", flush=True)

    stats = summarise(acc["joint"], acc["lab_joint"], acc, racc["tally"])
    internal = {
        "recipient_records_equal_pairs": racc["records_read"] == acc["pairs"],
        "recipient_view_totals_equal_pair_totals": all(
            int(racc["pairs_by_view"][v]) == stats["views"][view]["pairs_in_view"]
            for v, view in enumerate(VIEWS)),
        "joint_histogram_sums_to_pairs": stats["authored_pairs"] == acc["pairs"],
    }
    if not keep_scratch:
        shutil.rmtree(scratch)
    return {
        "chain": chain,
        "purpose": "share of the filtered (authored-only) ERC-20 counterparty graph that a value "
                   "floor decides, and its labelled-poisoning lower bound",
        "definitions": {
            "authored": "registry token, value > 0, non-systemic endpoints, not a self-pair",
            "pair_level": "floors met by the largest single authored transfer of the pair",
            "sub_floor_only": "pair that never reaches the floor",
            "active_recipient": "recipient with >= 1 inbound sender at or above the floor",
            "pure_broadcaster": f"sender with >= {BROADCAST_MIN} sub-floor-only recipients and "
                                "none at or above the floor",
            "labelled": "pair (lookalike -> victim) of an existing zero-value or counterfeit-token "
                        "poisoning candidate"},
        "readings_fixed_in_advance": READINGS,
        "valuation": [{"address": t["address"], "symbol": t["symbol"], "decimals": t["decimals"],
                       "price_usd": None if t["price"] is None else str(t["price"]),
                       "stable": t["stable"]} for t in tokens],
        "rows": {"authored_rows": int(tot["authored_rows"]), "kept_rows": int(tot["kept_rows"]),
                 "kept_rows_by_level": {view: {str(j): int(tot["rows_by_level"][v, j])
                                               for j in range(N_STORED)}
                                        for v, view in enumerate(VIEWS)},
                 "pair_records_written": int(tot["records_written"])},
        "labels": {"sources": label_sources, "distinct_labelled_pairs": int(len(label_keys)),
                   "strict": strict_labels, "files": list(label_files),
                   "max_victims_per_lookalike": label_cap},
        **stats,
        "internal_checks": internal,
        "scope": {"chunks_scanned": len(logs), "chunks_skipped_incomplete": skipped,
                  "limit_chunks": limit_chunks, "partitions": n_partitions,
                  "batch_rows": batch_rows, "workers": workers,
                  "systemic_bytes": ep.SYSTEMIC_ZERO_BYTES},
        "wall_seconds": {"labels": round(t_lab - t0, 1), "pass1": round(t1 - t_lab, 1),
                         "pass2": round(t2 - t1, 1), "pass3": round(t3 - t2, 1),
                         "total": round(time.time() - t0, 1)},
    }


def validate(result: dict, out_dir: Path) -> dict:
    """Cross-check with the edge-provenance artefact of the same chain and the internal checks."""
    fp = out_dir / f"edge_provenance_{result['chain']}.json"
    internal_ok = all(result["internal_checks"].values())
    if not fp.exists():
        return {"ok": False, "reason": f"{fp.name} missing: nothing to validate against",
                "internal_ok": internal_ok}
    ref = json.loads(fp.read_text())
    v1 = (result["rows"]["authored_rows"], ref["rows"]["by_class"]["A_authored"])
    v2 = (result["authored_pairs"], ref["pairs"]["with_authored_record"])
    return {"ok": v1[0] == v1[1] and v2[0] == v2[1] and internal_ok, "against": fp.name,
            "V1_authored_rows": {"this_run": v1[0], "reference": v1[1], "match": v1[0] == v1[1]},
            "V2_authored_pairs": {"this_run": v2[0], "reference": v2[1], "match": v2[0] == v2[1]},
            "V3_internal": result["internal_checks"]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--chain-dir", default=None)
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--runs-dir", default="/Volumes/Crucial X9/forged_edges_runs",
                    help="scratch for partition files; must be on the external drive")
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None,
                    help="pilot: scan only the first N chunks; the artefact is named _PILOT")
    ap.add_argument("--keep-scratch", action="store_true")
    ap.add_argument("--strict-labels", action="store_true",
                    help="labelled intersection from zero-value candidates only and lookalikes "
                         f"with at most {STRICT_MAX_VICTIMS} victims; artefact suffix _strictlabels")
    a = ap.parse_args(argv)
    if a.workers < 1 or a.workers > ep.DEFAULT_WORKERS:
        raise SystemExit(f"--workers must be between 1 and {ep.DEFAULT_WORKERS}")

    chain_dir = Path(a.chain_dir) if a.chain_dir else REPO / "data" / "raw" / "hypersync" / a.chain
    results_dir, out_dir = Path(a.results_dir), Path(a.out_dir)
    pilot = a.limit_chunks is not None
    suffix = "_strictlabels" if a.strict_labels else ""
    scratch = Path(a.runs_dir) / a.chain / (("dust_pilot" if pilot else "dust") + suffix)
    if not pilot:
        ref = out_dir / f"edge_provenance_{a.chain}.json"
        rows = json.loads(ref.read_text())["rows"]["by_class"]["A_authored"] if ref.exists() else 0
        need = rows * (REC_BYTES + RREC_BYTES)
        Path(a.runs_dir).mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(a.runs_dir).free
        if need and free < need * 1.2:
            raise SystemExit(f"need about {need / 1e9:.0f} GB of scratch in the worst case, "
                             f"{free / 1e9:.0f} GB free under {a.runs_dir}")

    res = run(a.chain, chain_dir, results_dir, scratch, a.workers, a.limit_chunks,
              keep_scratch=a.keep_scratch, strict_labels=a.strict_labels)
    res["manifest"] = ep.manifest(Path(__file__).resolve(), chain_dir,
                                  res["scope"]["chunks_scanned"])
    if pilot:
        res["validation"] = {"ok": None, "reason": "pilot: counts are partial by design"}
        name = f"dust_sweep_{a.chain}{suffix}_PILOT.json"
    else:
        res["validation"] = validate(res, out_dir)
        name = (f"dust_sweep_{a.chain}{suffix}.json" if res["validation"]["ok"]
                else f"dust_sweep_{a.chain}{suffix}_VALIDATION_FAILED.json")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / name).write_text(json.dumps(res, indent=2) + "\n")
    prim = res["views"]["stable"]["floors"][_floor_name(THRESHOLD_EXPONENTS.index(PRIMARY_EXPONENT))]
    print(json.dumps({"artefact": name, "reading": res["reading"],
                      "primary": {k: prim[k] for k in ("sub_floor_only_pairs",
                                                       "sub_floor_only_share",
                                                       "labelled_sub_floor_only_pairs")},
                      "validation": res["validation"], "wall_seconds": res["wall_seconds"]},
                     indent=2))
    return 0 if (pilot or res["validation"]["ok"]) else 2


if __name__ == "__main__":
    sys.exit(main())
