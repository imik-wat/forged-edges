#!/usr/bin/env python3
"""Victor's deposit-address-reuse heuristic (FC 2020, Algorithm 1) on three record sets, to see
whether records that anyone can write move the output of a published clustering method.

Research goal
-------------
The earlier tests measured pollution in the graph. This one runs a published method on it. The
method is F. Victor, "Address Clustering Heuristics for Ethereum", Financial Cryptography 2020,
Section 5.1 and Algorithm 1, which the paper itself calls its most effective heuristic:

    for each path  v_u -> v_d -> v_e  with  v_u not in V_exch,  v_d not in V_exch,  v_e in V_exch,
    same asset type on both hops,  amount(e1) - amount(e2) in [0, a_max],
    block(e2) - block(e1) in [0, t_max]:
        v_d is a deposit address; v_u uses it.
    A deposit address may forward to ONE exchange address only.
    User entities = weakly connected components of the (user, deposit) graph, deposit addresses
    removed. Entities above 1,000 addresses are set aside as implausible.

Published parameters for tokens: a_max = 0 ("In the case of tokens, amax is typically 0") and
t_max = 3,200 blocks, "approximately 13 hours". The paper extracts "all token Transfer events" and
states no value or token filter.

Arms (the only thing that differs between runs is which records enter the algorithm)
-------------------------------------------------------------------------------------
    raw       every ERC-20-shaped Transfer row, as the paper describes its extraction
    moderate  value > 0 and emitter not a known impersonator (exact or decorated)
    strict    registry tokens only, value > 0  (the "authored" records)
raw -> moderate isolates what zero-value and counterfeit-token records do. moderate -> strict is
the price of the sound filter in lost long-tail tokens; it is reported, never read as pollution.

Readings fixed BEFORE the first full run (2026-11-16), raw against moderate, primary variant:
    moves    >= 1% of deposit addresses differ (symmetric difference over union), OR >= 1% of the
             users in multi-address entities differ, OR >= 1% of common users change entity
    barely   all three below 0.1%
    small    otherwise
A "barely" is a real result: it would mean this heuristic is incidentally robust to the pollution
that exists, whatever an adversary could do to it on purpose.

POST HOC, added after the first full run (2026-11-16) and labelled as such in the artefact. The
first run read "moves" on the third leg alone: about 349,000 users "changed entity" because one
entity of that size, which the method itself sets aside as implausible, absorbed a few small ones.
The fixed reading is kept and reported unchanged. Beside it the artefact now carries
`within_cutoff`: the same comparison restricted to users whose entity has at most 1,000 addresses
in both arms, i.e. the entities the published method keeps. Two attribution arms were added too:
`no_zero` (raw without zero-value rows) and `no_counterfeit` (raw without known impersonators).

Declared deviations from the paper
----------------------------------
D1  Token transfers only. The corpus holds no native-ETH transactions, and those cannot carry a
    forged sender anyway.
D2  t_max. 3,200 Ethereum blocks are about 13 hours; 3,200 Arbitrum blocks are about 13 minutes.
    Primary: block(e2) >= block(e1) and timestamp difference <= 46,800 s. The literal 3,200-block
    window is run beside it as a sensitivity variant.
D3  No EOA test on users. The paper keeps only EOA users; that needs `eth_getCode` for every
    candidate. It is omitted in ALL arms alike, so it cannot create a difference between arms, but
    absolute counts are not comparable with the paper's.
D4  No miner exclusion (Arbitrum has no miners). The zero address is excluded as user and as
    deposit address: it is where mints come from, not an account.
D5  Exchange addresses: the paper used Etherscan's exchange label plus manual additions. Here:
    `dune` = the open CEX address list of Dune's spellbook (primary), `arbiscan` = the Arbiscan
    exchange labels (sensitivity). Both are pinned by commit under data/labels/.

Architecture
------------
Pass 1 (per chunk): rows whose recipient is an exchange address -> second-hop records, partitioned
by deposit candidate. Between passes: a sorted array of 64-bit hashes of (candidate, token, amount).
Pass 2 (per chunk): rows whose (recipient, token, amount) hash is in that array -> first-hop
records. A hash collision only lets an extra row through; every match is decided on the full
72-byte key. Pass 3 (per partition): exact matching for each arm and window, the single-exchange
rule, and the user/deposit edges. Final: connected components per arm and the cross-arm comparison.

Validation built in: rows with non-empty data in each pass == results/<chain>_detection.json
`total_erc20_transfers`; records read == records written; strict within moderate within raw at the
record level. The matching is tested against a brute-force reference in tests/.

Failure modes (loud): missing label file; block without a timestamp; block number >= 2^32;
malformed field widths; partition file of the wrong size; any validation mismatch.
Dependencies: numpy, pyarrow, scipy; `edge_provenance.py`, `dust_sweep.py` (helpers only);
`analysis/src`. No network.
Limitations: D1-D5; whole-history matching; the comparison says what the records present on the
chain did to this method, not what an adversary aiming at it could do.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import dust_sweep as ds  # noqa: E402
import edge_provenance as ep  # noqa: E402

from src.dataio import ERC20_DATA_HEXLEN  # noqa: E402

REPO = ep.REPO
REC = np.dtype([("vd", "V20"), ("other", "V20"), ("token", "V20"), ("amount", "V32"),
                ("block", "<u8"), ("ts", "<u8"), ("cls", "u1")])
KEY_WIDTH = 72                                   # deposit candidate + token + amount
T_MAX_SECONDS = 13 * 3600                        # "approximately 13 hours"
T_MAX_BLOCKS = 3200                              # the published figure, literal
WINDOWS = ("seconds", "blocks")
ARMS = {"raw": ep.A | ep.Z | ep.C | ep.D | ep.O | ep.OZ, "moderate": ep.A | ep.O, "strict": ep.A,
        "no_zero": ep.A | ep.C | ep.D | ep.O,               # attribution arms, added post hoc
        "no_counterfeit": ep.A | ep.Z | ep.O | ep.OZ}
COMPARISONS = {"raw_vs_moderate": ("raw", "moderate"), "moderate_vs_strict": ("moderate", "strict"),
               "raw_vs_strict": ("raw", "strict"), "raw_vs_no_zero": ("raw", "no_zero"),
               "raw_vs_no_counterfeit": ("raw", "no_counterfeit")}
LARGE_ENTITY = 1000
CHAIN_IDS = {"arbitrum-one": "42161", "optimism": "10", "base": "8453", "zksync-era": "324"}
ARBISCAN_EXCHANGE_LABELS = ("exchange", "binance", "coinbase", "kucoin")
LABELS_DIR = HERE.parent / "data" / "labels"
SCAN_COLUMNS = ["address", "data", "topic1", "topic2", "block_number"]
HASH_SEED = np.uint64(0x9E3779B97F4A7C15)
HASH_MULT = np.uint64(0xBF58476D1CE4E5B9)

READINGS = {
    "fixed_on": "2026-11-16, before the first full run",
    "compared": "raw against moderate; window = seconds; labels = dune",
    "moves": ">= 0.01 of deposit addresses differ (symmetric difference / union) OR >= 0.01 of "
             "users in multi-address entities differ OR >= 0.01 of common users change entity",
    "barely": "all three < 0.001",
    "small": "otherwise",
}


# ================================================================================================
# Labels
# ================================================================================================
def load_exchange_addresses(chain: str, source: str, labels_dir: Path = LABELS_DIR):
    """Exchange addresses as a sorted (m, 20) uint8 matrix, plus provenance.

    `dune`: every address of spellbook's cex_evms_addresses.sql (one list for all EVM chains).
    `arbiscan`: rows of eth-labels accounts.csv for this chain whose label is an exchange label.
    Raises if the file is missing, or parses to nothing, or the tuple count disagrees with the
    number of lines that start a tuple (a guard against a silently partial parse).
    """
    if source == "dune":
        d = labels_dir / "dune-spellbook"
        sql = (d / "cex_evms_addresses.sql").read_text()
        rows = re.findall(r"\(\s*(0x[0-9a-fA-F]{40})\s*,\s*'((?:[^']|'')*)'", sql)
        starts = len(re.findall(r"^\s*,?\s*\(0x", sql, flags=re.M))
        if not rows or len(rows) != starts:
            raise RuntimeError(f"parsed {len(rows)} exchange tuples, {starts} tuple lines")
        addrs = {a.lower() for a, _ in rows}
        prov = {"exchanges": len({n for _, n in rows})}
    elif source == "arbiscan":
        d = labels_dir / "eth-labels"
        cid = CHAIN_IDS[chain]
        with open(d / "accounts.csv", newline="") as fh:
            addrs = {r["address"].lower() for r in csv.DictReader(fh)
                     if r["chainId"] == cid and r["label"] in ARBISCAN_EXCHANGE_LABELS}
        prov = {"labels": list(ARBISCAN_EXCHANGE_LABELS)}
        if not addrs:
            raise RuntimeError(f"no exchange label for chain id {cid}")
    else:
        raise ValueError(f"unknown label source {source!r}")
    mat = np.array([list(bytes.fromhex(a[2:])) for a in sorted(addrs)], dtype=np.uint8)
    prov.update({"source": source, "addresses": int(len(mat)),
                 "pinned": json.loads((d / "SOURCE.json").read_text())})
    return mat, prov


# ================================================================================================
# Pure helpers
# ================================================================================================
def rows_in(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Boolean mask: which rows of `a` (n, w) occur among the rows of `b` (m, w)."""
    import pyarrow.compute as pc
    if len(a) == 0 or len(b) == 0:
        return np.zeros(len(a), dtype=bool)
    return pc.is_in(ds._fsb(a), value_set=ds._fsb(b)).to_numpy(zero_copy_only=False)


def unique_rows(a: np.ndarray, return_inverse: bool = False):
    """Distinct rows of an (n, w) uint8 matrix, in byte order."""
    w = a.shape[1]
    v = np.ascontiguousarray(a).view(np.dtype((np.void, w))).ravel()
    if return_inverse:
        u, inv = np.unique(v, return_inverse=True)
        return u.view(np.uint8).reshape(-1, w), inv
    return np.unique(v).view(np.uint8).reshape(-1, w)


def field(rec: np.ndarray, name: str) -> np.ndarray:
    """A fixed-width byte field of a record array as an (n, width) uint8 matrix."""
    width = REC[name].itemsize
    return np.ascontiguousarray(rec[name]).view(np.uint8).reshape(-1, width)


def key_matrix(rec: np.ndarray) -> np.ndarray:
    return np.concatenate([field(rec, "vd"), field(rec, "token"), field(rec, "amount")], axis=1)


def key_hash(keys: np.ndarray) -> np.ndarray:
    """64-bit hash of (n, 72) keys. Used as a pre-filter only; never decides a match."""
    w = np.ascontiguousarray(keys).view("<u8")
    h = np.full(len(keys), HASH_SEED, dtype=np.uint64)
    for j in range(w.shape[1]):
        h = (h ^ w[:, j]) * HASH_MULT
        h ^= h >> np.uint64(29)
    return h


def block_timestamps(chunk_dir: Path) -> tuple[np.ndarray, np.ndarray]:
    """(block numbers ascending, timestamps) of one chunk. Timestamps are hex or decimal strings."""
    import pyarrow.parquet as pq
    t = pq.read_table(chunk_dir / "blocks.parquet", columns=["number", "timestamp"])
    nums = t.column("number").to_numpy()
    ts = np.array([int(x, 16) if x.startswith("0x") else int(x)
                   for x in t.column("timestamp").to_pylist()], dtype=np.uint64)
    order = np.argsort(nums, kind="stable")
    return nums[order].astype(np.uint64), ts[order]


def lookup_ts(nums: np.ndarray, ts: np.ndarray, blocks: np.ndarray) -> np.ndarray:
    """Timestamp of each block. Raises if a block is absent: a guessed time would move a window."""
    if len(blocks) == 0:
        return np.zeros(0, dtype=np.uint64)
    pos = np.searchsorted(nums, blocks)
    bad = (pos >= len(nums)) | (nums[np.minimum(pos, len(nums) - 1)] != blocks)
    if bad.any():
        raise RuntimeError(f"{int(bad.sum())} block(s) without a timestamp, e.g. {int(blocks[bad][0])}")
    return ts[pos]


def make_records(vd, other, token, amount, block, ts, cls) -> np.ndarray:
    rec = np.empty(len(cls), dtype=REC)
    for name, mat in (("vd", vd), ("other", other), ("token", token), ("amount", amount)):
        rec[name] = np.ascontiguousarray(mat).view(REC[name]).ravel()
    rec["block"], rec["ts"], rec["cls"] = block, ts, cls
    return rec


def match(e1: np.ndarray, e2: np.ndarray, window: str) -> tuple[np.ndarray, np.ndarray]:
    """Algorithm 1, lines 4-6, for tokens (a_max = 0).

    e1 (first hop) and e2 (second hop) are record arrays. Returns (m1, m2): m1[i] is True iff some
    e2 has the same (deposit candidate, token, amount), a block number not lower than e1[i]'s, and
    lies inside the window; m2 likewise for second hops. The nearest partner decides, which is
    enough for existence because block numbers and timestamps grow together.
    """
    m1, m2 = np.zeros(len(e1), dtype=bool), np.zeros(len(e2), dtype=bool)
    if len(e1) == 0 or len(e2) == 0:
        return m1, m2
    if max(int(e1["block"].max()), int(e2["block"].max())) >= 1 << 32:
        raise RuntimeError("block number does not fit the 32-bit slot of the composite key")
    _, inv = unique_rows(np.concatenate([key_matrix(e1), key_matrix(e2)]), return_inverse=True)
    g1, g2 = inv[:len(e1)].astype(np.uint64), inv[len(e1):].astype(np.uint64)
    c1, c2 = (g1 << np.uint64(32)) | e1["block"], (g2 << np.uint64(32)) | e2["block"]

    def inside(t_first, t_second, b_first, b_second):
        if window == "seconds":
            return (t_second.astype(np.int64) - t_first.astype(np.int64)) <= T_MAX_SECONDS
        return (b_second.astype(np.int64) - b_first.astype(np.int64)) <= T_MAX_BLOCKS

    o2 = np.argsort(c2, kind="stable")
    c2s = c2[o2]
    pos = np.searchsorted(c2s, c1, side="left")                 # nearest second hop at or after
    p = np.minimum(pos, len(c2s) - 1)
    same = (pos < len(c2s)) & ((c2s[p] >> np.uint64(32)) == g1)
    m1 = same & inside(e1["ts"], e2["ts"][o2][p], e1["block"], e2["block"][o2][p])

    o1 = np.argsort(c1, kind="stable")
    c1s = c1[o1]
    pos = np.searchsorted(c1s, c2, side="right") - 1            # nearest first hop at or before
    p = np.maximum(pos, 0)
    same = (pos >= 0) & ((c1s[p] >> np.uint64(32)) == g2)
    m2 = same & inside(e1["ts"][o1][p], e2["ts"], e1["block"][o1][p], e2["block"])
    return m1, m2


def deposit_edges(e1: np.ndarray, e2: np.ndarray, window: str) -> dict:
    """One arm, one window, one partition: matched paths, the single-exchange rule, and the
    distinct (user, deposit) edges as an (m, 40) uint8 matrix."""
    m1, m2 = match(e1, e2, window)
    out = {"matched_first_hops": int(m1.sum()), "matched_second_hops": int(m2.sum()),
           "deposit_single_exchange": 0, "deposit_dropped_multi_exchange": 0,
           "edges": np.zeros((0, 40), dtype=np.uint8)}
    if not m2.any():
        return out
    ex_pairs = unique_rows(np.concatenate([field(e2, "vd")[m2], field(e2, "other")[m2]], axis=1))
    vds, n_ex = np.unique(np.ascontiguousarray(ex_pairs[:, :20]).view(np.dtype((np.void, 20))).ravel(),
                          return_counts=True)               # exchange addresses per candidate
    single = np.ascontiguousarray(vds[n_ex == 1]).view(np.uint8).reshape(-1, 20)
    out["deposit_single_exchange"] = int(len(single))
    out["deposit_dropped_multi_exchange"] = int((n_ex > 1).sum())
    users = np.concatenate([field(e1, "other")[m1], field(e1, "vd")[m1]], axis=1)
    users = users[rows_in(users[:, 20:], single)]
    if len(users):
        out["edges"] = unique_rows(users)
    return out


# ================================================================================================
# Pass 1 and 2
# ================================================================================================
_G: dict = {}


def _init(registry, exact, decorated, exch, parts_dir, n_partitions, batch_rows, hash_file):
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)
    _G.update(reg=pa.array(registry, pa.string()), exact=pa.array(exact, pa.string()),
              dec=pa.array(decorated, pa.string()), exch=exch, parts=parts_dir, P=n_partitions,
              B=batch_rows, H=np.load(hash_file, mmap_mode="r") if hash_file else None)


def _decode_addr(col) -> np.ndarray:
    return ep.hex_to_bytes(ep.fixed_width_matrix(col, ep.ADDRESS_HEXLEN)[:, 2:])


def _decode_amount(col) -> np.ndarray:
    return ep.hex_to_bytes(ep.fixed_width_matrix(col, ERC20_DATA_HEXLEN)[:, 2:])


def scan_chunk(args) -> dict:
    """One chunk, one hop. hop 2: recipient is an exchange address. hop 1: the hash of (recipient,
    token, amount) is among the second-hop keys. Writes records partitioned by deposit candidate."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    lp, hop = args
    exch, H = _G["exch"], _G["H"]
    nums, tss = block_timestamps(Path(lp).parent)
    st = {"rows": 0, "nonempty_data": 0, "erc20": 0, "records": 0,
          "records_by_class": np.zeros(ep.N_MASKS, dtype=np.int64)}
    tag = os.getpid()
    for b in pq.ParquetFile(lp).iter_batches(batch_size=_G["B"], columns=SCAN_COLUMNS):
        data = b.column("data")
        st["rows"] += b.num_rows
        st["nonempty_data"] += pc.sum(pc.not_equal(data, "0x")).as_py() or 0
        sub = b.filter(pc.and_(pc.equal(pc.utf8_length(data), ERC20_DATA_HEXLEN),
                               pc.and_(pc.is_valid(b.column("topic1")),
                                       pc.is_valid(b.column("topic2")))))
        if not sub.num_rows:
            continue
        st["erc20"] += sub.num_rows
        r20, _ = ep.topic_addresses(sub.column("topic2"))
        if hop == 2:
            hit = rows_in(r20, exch)
        else:
            tok_all, amt_all = _decode_addr(sub.column("address")), _decode_amount(sub.column("data"))
            h = key_hash(np.concatenate([r20, tok_all, amt_all], axis=1))
            if len(H) == 0:
                continue
            pos = np.searchsorted(H, h)
            hit = (pos < len(H)) & (H[np.minimum(pos, len(H) - 1)] == h)
        if not hit.any():
            continue
        idx = np.flatnonzero(hit)
        sel = sub.take(idx)
        r20 = r20[idx]
        s20, _ = ep.topic_addresses(sel.column("topic1"))
        addr = pc.utf8_lower(sel.column("address"))
        cls = ep.class_masks(
            pc.is_in(addr, value_set=_G["reg"]).to_numpy(zero_copy_only=False),
            pc.is_in(addr, value_set=_G["exact"]).to_numpy(zero_copy_only=False),
            pc.is_in(addr, value_set=_G["dec"]).to_numpy(zero_copy_only=False),
            pc.equal(sel.column("data"), ep.ZERO_DATA).to_numpy(zero_copy_only=False))
        tok = tok_all[idx] if hop == 1 else _decode_addr(sel.column("address"))
        amt = amt_all[idx] if hop == 1 else _decode_amount(sel.column("data"))
        blocks = sel.column("block_number").to_numpy(zero_copy_only=False).astype(np.uint64)
        zero_s, zero_r = ep.systemic(s20, 20), ep.systemic(r20, 20)
        if hop == 2:      # deposit candidate = sender; not an exchange, not the zero address
            keep = ~(rows_in(s20, exch) | zero_s)
            vd, other = s20, r20
        else:             # user = sender; deposit candidate = recipient
            keep = ~(rows_in(s20, exch) | rows_in(r20, exch) | zero_s | zero_r
                     | (s20 == r20).all(axis=1))
            vd, other = r20, s20
        if not keep.any():
            continue
        rec = make_records(vd[keep], other[keep], tok[keep], amt[keep], blocks[keep],
                           lookup_ts(nums, tss, blocks[keep]), cls[keep])
        ds.append_records(rec.view(np.uint8).reshape(-1, REC.itemsize),
                          ep.partition_ids(field(rec, "vd"), _G["P"]), _G["parts"], tag)
        st["records"] += len(rec)
        st["records_by_class"] += np.bincount(rec["cls"], minlength=ep.N_MASKS)
    return st


def read_partition(part_dir) -> np.ndarray:
    if not Path(part_dir).is_dir():
        return np.zeros(0, dtype=REC)
    raw = ds._read_records(str(part_dir), REC.itemsize)
    return np.ascontiguousarray(raw).view(REC).ravel()


# ================================================================================================
# Pass 3
# ================================================================================================
def join_partition(args) -> dict:
    """All arms and windows for one partition. Appends the (user, deposit) edges of each to
    `<edges_dir>/<arm>_<window>/<pid>.bin` and returns the counts."""
    p1, p2, edges_dir = args
    e1, e2 = read_partition(p1), read_partition(p2)
    out = {"e1_read": int(len(e1)), "e2_read": int(len(e2))}
    for arm, bits in ARMS.items():
        a1, a2 = e1[(e1["cls"] & bits) != 0], e2[(e2["cls"] & bits) != 0]
        out[f"{arm}_e1"], out[f"{arm}_e2"] = int(len(a1)), int(len(a2))
        for window in WINDOWS:
            res = deposit_edges(a1, a2, window)
            edges = res.pop("edges")
            if len(edges):
                d = Path(edges_dir) / f"{arm}_{window}"
                d.mkdir(parents=True, exist_ok=True)
                with open(d / f"{os.getpid()}.bin", "ab") as fh:
                    fh.write(np.ascontiguousarray(edges).tobytes())
            for k, v in res.items():
                out[f"{arm}_{window}_{k}"] = v
    return out


# ================================================================================================
# Entities and comparison (pure)
# ================================================================================================
def encode_nodes(edge_sets: dict) -> tuple[dict, int]:
    """Map every address in every edge set to one integer id. edge_sets: name -> (m, 40) uint8.
    Returns ({name: (user_ids, deposit_ids)}, number of nodes)."""
    import pyarrow as pa
    import pyarrow.compute as pc

    names = list(edge_sets)
    blocks = [np.concatenate([edge_sets[n][:, :20], edge_sets[n][:, 20:]]) for n in names]
    allnodes = np.concatenate(blocks) if blocks else np.zeros((0, 20), np.uint8)
    if len(allnodes) == 0:
        return {n: (np.zeros(0, np.int64), np.zeros(0, np.int64)) for n in names}, 0
    enc = pc.dictionary_encode(ds._fsb(allnodes))
    enc = enc.combine_chunks() if isinstance(enc, pa.ChunkedArray) else enc
    ids = enc.indices.to_numpy(zero_copy_only=False).astype(np.int64)
    out, start = {}, 0
    for n in names:
        m = len(edge_sets[n])
        out[n] = (ids[start:start + m], ids[start + m:start + 2 * m])
        start += 2 * m
    return out, int(len(enc.dictionary))


def entities(users: np.ndarray, deposits: np.ndarray, n_nodes: int) -> dict:
    """Victor's user entities for one arm: components of the (user, deposit) graph with the
    deposit addresses removed. Returns per-node arrays and the summary counts."""
    from scipy.sparse import coo_matrix
    from scipy.sparse.csgraph import connected_components

    is_dep = np.zeros(n_nodes, dtype=bool)
    is_dep[deposits] = True
    is_user = np.zeros(n_nodes, dtype=bool)
    is_user[users] = True
    is_user &= ~is_dep
    if n_nodes == 0 or len(users) == 0:
        return {"labels": np.full(n_nodes, -1, np.int64), "is_user": is_user, "is_dep": is_dep,
                "summary": {"deposit_addresses": 0, "user_addresses": 0, "edges": 0,
                            "entities": 0, "entities_multi": 0, "users_in_multi": 0,
                            "largest_entity": 0, "entities_over_cutoff": 0,
                            "users_in_entities_over_cutoff": 0}}
    g = coo_matrix((np.ones(len(users), np.int8), (users, deposits)), shape=(n_nodes, n_nodes))
    _, labels = connected_components(g, directed=False)
    labels = labels.astype(np.int64)
    sizes = np.bincount(labels[is_user], minlength=int(labels.max()) + 1)
    multi, big = sizes >= 2, sizes > LARGE_ENTITY
    return {"labels": labels, "is_user": is_user, "is_dep": is_dep, "sizes": sizes,
            "summary": {"deposit_addresses": int(is_dep.sum()), "user_addresses": int(is_user.sum()),
                        "edges": int(len(users)), "entities": int((sizes >= 1).sum()),
                        "entities_multi": int(multi.sum()), "users_in_multi": int(sizes[multi].sum()),
                        "largest_entity": int(sizes.max()) if len(sizes) else 0,
                        "entities_over_cutoff": int(big.sum()),
                        "users_in_entities_over_cutoff": int(sizes[big].sum())}}


def _share(num, den):
    return None if den == 0 else float(num) / float(den)


def compare(a: dict, b: dict) -> dict:
    """Arm a against arm b on one node numbering (outputs of `entities`)."""
    dep_a, dep_b = a["is_dep"], b["is_dep"]
    dep_union = int((dep_a | dep_b).sum())
    dep_diff = int((dep_a ^ dep_b).sum())

    def in_multi(x):
        m = np.zeros(len(x["is_user"]), dtype=bool)
        if "sizes" in x:
            u = np.flatnonzero(x["is_user"])
            m[u] = x["sizes"][x["labels"][u]] >= 2
        return m
    ma, mb = in_multi(a), in_multi(b)
    common = np.flatnonzero(a["is_user"] & b["is_user"])

    def partition_change(users):
        """(changed, merged, split) for a set of users present in both arms. A user "changes
        entity" iff the set of these users it is grouped with differs between the arms, which
        holds exactly when its entity in one arm meets more than one entity of the other. Entity
        labels only name entities; the counts do not depend on the numbering."""
        if len(users) == 0:
            return 0, 0, 0
        la, lb = a["labels"][users], b["labels"][users]
        pairs = np.unique(np.stack([la, lb], axis=1), axis=0)
        ua, na = np.unique(pairs[:, 0], return_counts=True)
        ub, nb = np.unique(pairs[:, 1], return_counts=True)
        moved = (na[np.searchsorted(ua, la)] > 1) | (nb[np.searchsorted(ub, lb)] > 1)
        return int(moved.sum()), int((na > 1).sum()), int((nb > 1).sum())
    changed, merged, split = partition_change(common)
    small = common
    if "sizes" in a and "sizes" in b and len(common):
        small = common[(a["sizes"][a["labels"][common]] <= LARGE_ENTITY)
                       & (b["sizes"][b["labels"][common]] <= LARGE_ENTITY)]
    changed_s, merged_s, split_s = partition_change(small)
    out = {
        "deposit_only_in_first": int((dep_a & ~dep_b).sum()),
        "deposit_only_in_second": int((dep_b & ~dep_a).sum()),
        "deposit_in_both": int((dep_a & dep_b).sum()),
        "deposit_differing_share": _share(dep_diff, dep_union),
        "users_only_in_first": int((a["is_user"] & ~b["is_user"]).sum()),
        "users_only_in_second": int((b["is_user"] & ~a["is_user"]).sum()),
        "users_in_both": int(len(common)),
        "users_in_multi_differing": int((ma ^ mb).sum()),
        "users_in_multi_differing_share": _share(int((ma ^ mb).sum()), int((ma | mb).sum())),
        "common_users_changing_entity": changed,
        "common_users_changing_entity_share": _share(changed, len(common)),
        "first_entities_joining_several_second_entities": merged,
        "second_entities_joining_several_first_entities": split,
        "within_cutoff": {
            "post_hoc": True,
            "meaning": f"users whose entity has at most {LARGE_ENTITY} addresses in both arms",
            "users": int(len(small)),
            "users_changing_entity": changed_s,
            "users_changing_entity_share": _share(changed_s, len(small)),
            "first_entities_joining_several_second_entities": merged_s,
            "second_entities_joining_several_first_entities": split_s},
    }
    shares = [out["deposit_differing_share"], out["users_in_multi_differing_share"],
              out["common_users_changing_entity_share"]]
    if any(s is None for s in shares):
        out["reading"] = "undefined (empty denominator)"
    elif any(s >= 0.01 for s in shares):
        out["reading"] = "moves"
    elif all(s < 0.001 for s in shares):
        out["reading"] = "barely"
    else:
        out["reading"] = "small"
    post = [out["deposit_differing_share"], out["users_in_multi_differing_share"],
            out["within_cutoff"]["users_changing_entity_share"]]
    out["within_cutoff"]["reading_post_hoc"] = (
        "undefined (empty denominator)" if any(x is None for x in post)
        else "moves" if any(x >= 0.01 for x in post)
        else "barely" if all(x < 0.001 for x in post) else "small")
    return out


def read_edges(edges_dir: Path, name: str) -> np.ndarray:
    d = edges_dir / name
    if not d.is_dir():
        return np.zeros((0, 40), dtype=np.uint8)
    return ds._read_records(str(d), 40)


def analyse(edges_dir: Path) -> dict:
    """Entities per arm and the three cross-arm comparisons, for each window."""
    out = {}
    for window in WINDOWS:
        sets = {arm: read_edges(edges_dir, f"{arm}_{window}") for arm in ARMS}
        ids, n = encode_nodes(sets)
        ent = {arm: entities(ids[arm][0], ids[arm][1], n) for arm in ARMS}
        out[window] = {"arms": {arm: ent[arm]["summary"] for arm in ARMS}}
        for name, (x, y) in COMPARISONS.items():
            out[window][name] = compare(ent[x], ent[y])
    return out


# ================================================================================================
# Orchestration
# ================================================================================================
def _add(acc, new):
    if acc is None:
        return dict(new)
    for k, v in new.items():
        acc[k] = acc[k] + v
    return acc


def run(chain: str, chain_dir: Path, results_dir: Path, scratch: Path, workers: int,
        label_source: str = "dune", limit_chunks: int | None = None,
        n_partitions: int = ep.N_PARTITIONS, batch_rows: int = ep.BATCH_ROWS,
        keep_scratch: bool = False, labels_dir: Path = LABELS_DIR,
        reuse_scan: bool = False) -> dict:
    """Scan, join and analyse one chain. With `reuse_scan`, the two scan passes are skipped when
    `scratch` holds the hop records of an earlier run with the same chain, labels, chunk limit and
    partition count (checked against `scan_stats.json`); only the join and the analysis run."""
    t0 = time.time()
    registry, exact, decorated = ep.load_token_sets(chain, results_dir)
    exch, label_prov = load_exchange_addresses(chain, label_source, labels_dir)
    logs, skipped = ep.completed_logs(chain_dir)
    if not logs:
        raise RuntimeError(f"no completed chunk under {chain_dir}")
    if limit_chunks is not None:
        logs = logs[:limit_chunks]
    p1, p2, edges_dir = scratch / "hop1", scratch / "hop2", scratch / "edges"
    stats_file, hash_file = scratch / "scan_stats.json", scratch / "hop2_key_hashes.npy"
    scan_key = {"chain": chain, "label_source": label_source, "limit_chunks": limit_chunks,
                "n_partitions": n_partitions, "chunks": len(logs),
                "exchange_addresses": int(len(exch))}
    reused = reuse_scan and stats_file.exists()
    if reused:
        saved = json.loads(stats_file.read_text())
        if saved["key"] != scan_key:
            raise RuntimeError(f"{stats_file} belongs to another configuration: {saved['key']}")
        shutil.rmtree(edges_dir, ignore_errors=True)
    elif scratch.exists() and any(scratch.iterdir()):
        raise RuntimeError(f"{scratch} is not empty; remove it or choose another run directory")
    for d in (p1, p2, edges_dir):
        d.mkdir(parents=True, exist_ok=True)

    def scan(hop, parts, hfile):
        tot = None
        with ProcessPoolExecutor(max_workers=workers, initializer=_init,
                                 initargs=(registry, exact, decorated, exch, str(parts),
                                           n_partitions, batch_rows, hfile)) as ex:
            for i, st in enumerate(ex.map(scan_chunk, [(lp, hop) for lp in logs]), 1):
                tot = _add(tot, st)
                if i % 20 == 0 or i == len(logs):
                    print(f"  hop {hop}: {i}/{len(logs)} chunks, {tot['records']:,} records, "
                          f"{time.time() - t0:.0f}s", flush=True)
        return tot

    if reused:
        s1, s2 = ({**saved[k], "records_by_class": np.array(saved[k]["records_by_class"])}
                  for k in ("s1", "s2"))
        n_hashes = saved["hashes"]
        t1 = t2 = time.time()
    else:
        s2 = scan(2, p2, None)
        hashes = [key_hash(key_matrix(read_partition(d))) for d in sorted(p2.glob("p*"))
                  if d.is_dir()]
        H = np.unique(np.concatenate(hashes)) if hashes else np.zeros(0, dtype=np.uint64)
        np.save(hash_file, H)
        n_hashes = int(len(H))
        t1 = time.time()
        s1 = scan(1, p1, str(hash_file))
        t2 = time.time()
        stats_file.write_text(json.dumps({
            "key": scan_key, "hashes": n_hashes,
            "script_sha256": ep.manifest(Path(__file__).resolve(), chain_dir, 0)["script_sha256"],
            "s1": {**{k: int(v) for k, v in s1.items() if k != "records_by_class"},
                   "records_by_class": s1["records_by_class"].tolist()},
            "s2": {**{k: int(v) for k, v in s2.items() if k != "records_by_class"},
                   "records_by_class": s2["records_by_class"].tolist()}}) + "\n")

    jobs = [(str(p1 / f"p{i:04d}"), str(p2 / f"p{i:04d}"), str(edges_dir))
            for i in range(n_partitions)]
    acc = None
    with ProcessPoolExecutor(max_workers=workers, initializer=ds._merge_init) as ex:
        for res in ex.map(join_partition, jobs):
            acc = _add(acc, res)
    t3 = time.time()
    print(f"  join: {acc['e1_read']:,} first hops, {acc['e2_read']:,} second hops, {t3 - t2:.0f}s",
          flush=True)
    result = analyse(edges_dir)
    internal = {
        "first_hops_read_equal_written": acc["e1_read"] == s1["records"],
        "second_hops_read_equal_written": acc["e2_read"] == s2["records"],
        "arms_nested_at_record_level": (acc["strict_e1"] <= acc["moderate_e1"] <= acc["raw_e1"]
                                        and acc["strict_e2"] <= acc["moderate_e2"] <= acc["raw_e2"]),
        "raw_arm_uses_every_record": (acc["raw_e1"] == acc["e1_read"]
                                      and acc["raw_e2"] == acc["e2_read"]),
    }
    scan_sha = json.loads(stats_file.read_text())["script_sha256"]
    if not keep_scratch:
        shutil.rmtree(scratch)

    def by_class(v):
        return {ep.BIT_NAMES[b]: int(v[b]) for b in ep.BIT_NAMES}

    return {
        "chain": chain,
        "purpose": "Victor (FC 2020) deposit-address reuse, token part, on raw / moderate / strict "
                   "record sets",
        "method": {"source": "F. Victor, Address Clustering Heuristics for Ethereum, FC 2020, "
                             "Section 5.1, Algorithm 1",
                   "a_max_tokens": 0, "t_max_seconds": T_MAX_SECONDS, "t_max_blocks": T_MAX_BLOCKS,
                   "single_exchange_rule": True, "entity_cutoff": LARGE_ENTITY,
                   "deviations": ["D1 token transfers only", "D2 t_max by timestamp (primary) and "
                                  "by 3,200 blocks (sensitivity)", "D3 no EOA test on users, in "
                                  "every arm", "D4 no miners; zero address excluded",
                                  "D5 exchange labels from pinned public lists"]},
        "arms": {"raw": "every ERC-20-shaped row", "moderate": "value > 0, emitter not a known "
                 "impersonator", "strict": "registry tokens, value > 0"},
        "readings_fixed_in_advance": READINGS,
        "labels": label_prov,
        "rows": {"hop2_scan": {k: int(s2[k]) for k in ("rows", "nonempty_data", "erc20", "records")},
                 "hop1_scan": {k: int(s1[k]) for k in ("rows", "nonempty_data", "erc20", "records")},
                 "second_hop_records_by_class": by_class(s2["records_by_class"]),
                 "first_hop_records_by_class": by_class(s1["records_by_class"]),
                 "distinct_second_hop_key_hashes": n_hashes,
                 "scan_reused": bool(reused), "scan_script_sha256": scan_sha},
        "matching": {k: int(v) for k, v in acc.items()},
        "windows": result,
        "reading": result["seconds"]["raw_vs_moderate"]["reading"],
        "internal_checks": internal,
        "scope": {"chunks_scanned": len(logs), "chunks_skipped_incomplete": skipped,
                  "limit_chunks": limit_chunks, "partitions": n_partitions,
                  "batch_rows": batch_rows, "workers": workers},
        "wall_seconds": {"hop2": round(t1 - t0, 1), "hop1": round(t2 - t1, 1),
                         "join": round(t3 - t2, 1), "total": round(time.time() - t0, 1)},
    }


def validate(result: dict, results_dir: Path) -> dict:
    fp = results_dir / f"{result['chain']}_detection.json"
    internal_ok = all(result["internal_checks"].values())
    if not fp.exists():
        return {"ok": False, "reason": f"{fp.name} missing", "internal_ok": internal_ok}
    pub = json.loads(fp.read_text()).get("total_erc20_transfers")
    v = {h: {"this_run": result["rows"][h]["nonempty_data"], "published": pub,
             "match": result["rows"][h]["nonempty_data"] == pub} for h in ("hop2_scan", "hop1_scan")}
    return {"ok": all(x["match"] for x in v.values()) and internal_ok, "against": fp.name,
            "V1_total_erc20": v, "V2_internal": result["internal_checks"]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--chain-dir", default=None)
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--runs-dir", default="/Volumes/Crucial X9/forged_edges_runs")
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--labels", choices=("dune", "arbiscan"), default="dune")
    ap.add_argument("--limit-chunks", type=int, default=None)
    ap.add_argument("--keep-scratch", action="store_true")
    ap.add_argument("--reuse-scan", action="store_true",
                    help="skip the two scan passes if the scratch of an earlier --keep-scratch run "
                         "with the same configuration is present")
    a = ap.parse_args(argv)
    if a.workers < 1 or a.workers > ep.DEFAULT_WORKERS:
        raise SystemExit(f"--workers must be between 1 and {ep.DEFAULT_WORKERS}")
    chain_dir = Path(a.chain_dir) if a.chain_dir else REPO / "data" / "raw" / "hypersync" / a.chain
    pilot = a.limit_chunks is not None
    suffix = "" if a.labels == "dune" else f"_{a.labels}"
    scratch = Path(a.runs_dir) / a.chain / (("deposit_pilot" if pilot else "deposit") + suffix)
    res = run(a.chain, chain_dir, Path(a.results_dir), scratch, a.workers, a.labels,
              a.limit_chunks, keep_scratch=a.keep_scratch, reuse_scan=a.reuse_scan)
    res["manifest"] = ep.manifest(Path(__file__).resolve(), chain_dir,
                                  res["scope"]["chunks_scanned"])
    out_dir = Path(a.out_dir)
    if pilot:
        res["validation"] = {"ok": None, "reason": "pilot: counts are partial by design"}
        name = f"deposit_reuse_{a.chain}{suffix}_PILOT.json"
    else:
        res["validation"] = validate(res, Path(a.results_dir))
        name = (f"deposit_reuse_{a.chain}{suffix}.json" if res["validation"]["ok"]
                else f"deposit_reuse_{a.chain}{suffix}_VALIDATION_FAILED.json")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / name).write_text(json.dumps(res, indent=2) + "\n")
    w = res["windows"]["seconds"]
    print(json.dumps({"artefact": name, "reading": res["reading"],
                      "raw_vs_moderate": w["raw_vs_moderate"], "validation": res["validation"],
                      "wall_seconds": res["wall_seconds"]}, indent=2))
    return 0 if (pilot or res["validation"]["ok"]) else 2


if __name__ == "__main__":
    sys.exit(main())
