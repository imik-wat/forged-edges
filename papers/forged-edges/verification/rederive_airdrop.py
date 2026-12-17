#!/usr/bin/env python3
"""Independent re-derivation of the airdrop multi-participation measurement (E10).

Change of 2026-11-23, before any run on data: a share with an
empty denominator is null and its comparison reads "undefined (empty denominator)", the convention
of every artefact of the tree (README, "How to read an artefact"). Before the change, this script read
such a share as 0. Nothing else was changed. The script was written with sight of one line of the
measurement's `main` (where the impersonator list is loaded) and nothing else of it.

Change of 2026-11-25, after part 1 on Arbitrum One had agreed (135 of 135
counts) and before any part-2 request: on Arbitrum One part 2 as
written would ask 1,900,693 transactions, one request each with a 2 s pause (about 50 days). The
option `--part2-sample N` (seed `--part2-seed`) restricts part 2 to every transaction that carries
a record of a forged link, plus N of the other transactions drawn uniformly without replacement
with a fixed seed, each with all of its records. With no disagreement among N sampled transactions,
the one-sided 95% upper bound on the share of disagreeing transactions among the others is about
3/N (N = 3,000: 0.1%, the "barely" threshold of the readings). The output states the rule, the
population and the sample (`part2_selection`). Without the option part 2 runs as written. Nothing
else was changed.

Purpose
-------
E10 runs F. Victor's airdrop multi-participation heuristic (FC 2020, Section 5.2) on the ERC-20
Transfer logs of a rollup, on three record sets, and attributes every forwarding record by its
transaction receipt (design of record: `docs/EXPERIMENT_BREADTH.md`, sections 3.1 to 3.8). This
script derives the counts of an E10 artefact (`results/airdrop_<chain>_w<from>-<to>[_PILOT].json`)
again, from the raw parquet and the shared inputs, and compares them one by one.

Rules followed
--------------
Written from the design text and notes on its interpretation, NOT from the
measurement code: it imports nothing from `papers/forged-edges/scripts`, and
`scripts/airdrop_multiparticipation.py` and its tests were not read. Rules as implemented here:
* ERC-20-shaped row: `data` of exactly 66 characters, `topic1` and `topic2` not null. Source = last
  20 bytes of topic1, recipient = last 20 bytes of topic2, amount = the 32 bytes of `data`.
* Distribution = all shaped rows with one exact (source, token, amount) key over the window. Airdrop
  = at least 1,000 distinct recipients and, over the transfers ordered by (block, log index), a
  median of consecutive differences (numpy semantics: mean of the two middle values for an even
  count) of at most 15 s by block timestamp (primary) or below 2 blocks (literal). The consecutive
  differences depend only on the sorted block sequence, so the log index never changes a median.
  Both medians are evaluated exactly in integers (twice the median against 30 and against 4).
* Forward = a shaped row from a recipient r of airdrop A with A's token and amount, at a block at
  or after r's first receipt of A; one joined record per (forward row, airdrop), over the airdrops
  passing either timing rule. Collector rules: collector differs from r, is not the zero address,
  is not on the Dune exchange list. Aggregation = (airdrop, collector) with at least two distinct
  recipients; the collector must be an active EOA in the account-kind cache (code "a").
* Record sets filter airdrops: moderate = amount > 0 and token neither an exact nor a decorated
  impersonator; strict = registry token and amount > 0. Links are directed pairs (recipient,
  collector); entities are connected components; entities of more than 1,000 addresses are set
  aside, and every count of an arm and every comparison is made on the kept output.
* Evidence kinds per distinct record (transaction, log index) of raw's qualifying aggregations, in
  this order: registry_positive (registry token, amount > 0; no receipt needed); no_receipt (no
  cached receipt, or its transfer list does not hold [log_index, token, r, c, value_hex] exactly);
  owner_sent (receipt `from` = r); owner_code (receipt `to` = r); emitter_controlled (token outside
  the registry); stranger_zero_transfer (registry token, amount 0, and no transfer of that token
  with a positive value out of r in the receipt); unexplained (the rest). Link class, first that
  applies: owner_caused, incomplete, forged (every record stranger_zero_transfer), unresolved.
* Attribution arms remove links by class from raw's qualifying aggregations and apply agg_min, the
  joining and the cutoff again. Comparisons: shares of differing kept links, kept addresses and
  entities over the union; "moves" if any share is at least 0.01, "barely" if all are below 0.001,
  "small" otherwise. E10-L verdict: "moves" if raw vs no_forged moves; "not attributed (upper bound
  moves, lower bound does not)" if only raw vs owner_caused moves; otherwise the upper bound's
  reading.

Method (how it differs from the measurement's design, section 3.6)
------------------------------------------------------------------
1. Pass 1 counts a 64-bit fingerprint of each row's 72-byte key (own mixing function, token first)
   per chunk, and sums the counts over the window in 256 ranges of the fingerprint value. The
   fingerprints counted at least 1,000 times form a pre-filter: a key with 1,000 rows always passes,
   and a collision can only let extra rows through. The fingerprint never decides anything.
2. Pass 2 extracts every row whose fingerprint passes, decodes its full key, and groups the rows of
   each chunk by EXACT key with sort-based dense ranking: the key is read as nine big-endian 64-bit
   words, each word is ranked with `np.unique`, and the rank of the prefix and the rank of the next
   word are combined order-preservingly and ranked again. The local key tables of all chunks are
   merged by the same exact ranking, so every key's rows are known across chunk boundaries. Keys
   with at least 1,000 rows are processed in batches; within a batch, blocks are sorted per key,
   the gap medians and the distinct recipients (exact dense ranking of the 20-byte recipient) are
   computed per key, and the airdrop decision is made per exact key. Rows extracted per chunk are
   checked against the pass-1 counts of the passing fingerprints.
3. Pass 3 extracts the rows whose fingerprint equals that of some forward key (token, recipient,
   amount) of an airdrop recipient; the join compares the full 72-byte forward key byte by byte
   and applies the block cutoff. Rows extracted per chunk are checked against pass 1 again.
4. Collector rules, kinds, aggregations, links, entities (scipy connected components), evidence
   kinds from the cached receipts with this script's own normalisation, link classes, arms,
   comparisons and readings are then computed in memory.
Part 2 (network, only with --network): for every link in raw's kept output that is forged, or
owner_caused with no registry_positive record (its class rests on receipts), the receipts of its
records that the cache holds are fetched again with `eth_getTransactionReceipt` from providers
other than the one(s) that served the cache, each other provider in turn, two rounds, 2 s after
every request. The raw receipt is decoded here (Transfer logs with three topics and 32 bytes of
data); `from`, `to`, the presence of the record's Transfer log and the evidence kind recomputed
from the raw receipt must equal what part 1 used.

What is shared with the measurement (inputs, taken as data; a defect in them is NOT detected)
-------------------------------------------------------------------------------------------
the Transfer corpus (`data/raw/hypersync/<chain>/chunk_*/{logs,blocks}.parquet`), the token registry
(`analysis/src/registry.py`), the impersonator list (`results/<chain>_fake_tokens.csv` at the
repository root, column `match`: `exact`, anything else decorated), the pinned Dune exchange list
(parsed here with its own expression and the same tuple-count guard), the account-kind cache
(`data/account_status/<chain>.json`; a looked-up collector missing from it raises) and the receipt
cache (`data/receipts_airdrop/<chain>.jsonl`). Part 2 re-checks the receipt cache.

Inputs: `--artefact` (the E10 result; its `window.blocks` gives [first block, end block) on the chunk
grid; a pilot restricts the scan to those chunks). Paths of the shared inputs can be overridden.
Outputs: `verification/rederive_airdrop_<chain>[_pilot].json` (counts, agreement table, part 2; no
address). Scratch: `/Volumes/Crucial X9/forged_edges_runs/<chain>/airdrop_rederive/w<from>-<to>/`.
Failure modes: a missing input, a malformed hex field, a block without a timestamp, a chunk-grid gap,
a row-count mismatch between passes or with `total_erc20_transfers` (whole-history run), a
collector without a cached kind, or conflicting cache entries raise; exit status 1 if any count
differs from the artefact, or (part 2) a receipt is not served or differs.
Complexity: three reads of the corpus (pass 1 reads four columns, pass 3 also the hash); memory per
worker bounded by one chunk's fingerprints (8 bytes per row) or its extracted rows; the batch step
by `--batch-rows` rows (about 100 bytes each); disk about 12 bytes per row for pass 1 plus 36 bytes
per candidate row and 144 bytes per forward candidate.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
FE = HERE.parent
REPO = FE.parents[1]
DRIVE = "/Volumes/Crucial X9/"
SCRATCH_ROOT = Path("/Volumes/Crucial X9/forged_edges_runs")
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

MIN_RECIPIENTS = 1000
PRIMARY_TWICE_MEDIAN_SECONDS_MAX = 30       # median gap <= 15 s
LITERAL_TWICE_MEDIAN_BLOCKS_BELOW = 4       # median gap < 2 blocks
AGG_MIN = 2
ENTITY_MAX = 1000
MOVES, BARELY = 0.01, 0.001
MAX_WORKERS = 4
BATCH_ROWS = 100_000_000
JOIN_STEP = 2_000_000
TS_MISSING = np.uint32(0xFFFFFFFF)
KEY_BYTES = 72                              # token 0:20 | source 20:40 | amount 40:72

TOKEN_CLASSES = ("registry", "exact_impersonator", "decorated_impersonator", "other")
KINDS = ("registry_positive", "owner_sent", "owner_code", "stranger_zero_transfer",
         "emitter_controlled", "unexplained", "no_receipt")
OWNER_KINDS = {"registry_positive", "owner_sent", "owner_code"}
LINK_CLASSES = ("owner_caused", "incomplete", "forged", "unresolved")
ARM_FIELDS = ("aggregations", "candidate_links", "links_kept", "addresses", "entities",
              "entities_of_two", "entities_of_three_to_ten", "entities_over_ten", "largest_entity",
              "entities_set_aside", "addresses_set_aside")
COMPARISONS = {"raw_vs_moderate": ("raw", "moderate"), "moderate_vs_strict": ("moderate", "strict"),
               "raw_vs_no_forged": ("raw", "no_forged"),
               "raw_vs_owner_caused": ("raw", "owner_caused")}
COMPARISON_FIELDS = ("pairs_only_in_first", "pairs_only_in_second", "pairs_in_both",
                     "addresses_only_in_first", "addresses_only_in_second", "addresses_in_both",
                     "entities_first", "entities_second", "entities_identical", "reading")
NOT_ATTRIBUTED = "not attributed (upper bound moves, lower bound does not)"

RAW_ENDPOINTS = {"arbitrum-one": ["https://arb1.arbitrum.io/rpc", "https://arbitrum.drpc.org",
                                  "https://arbitrum-one.public.blastapi.io",
                                  "https://api.zan.top/arb-one"],
                 "optimism": ["https://mainnet.optimism.io", "https://10.rpc.thirdweb.com",
                              "https://optimism.drpc.org", "https://optimism.gateway.tenderly.co"]}
RAW_PACE = 2.0
RAW_ROUNDS = 2
USER_AGENT = "research-client"

_NIB = np.full(256, 255, dtype=np.uint8)
for _i, _c in enumerate(b"0123456789abcdef"):
    _NIB[_c] = _i
for _i, _c in enumerate(b"ABCDEF"):
    _NIB[_c] = 10 + _i

# fingerprint constants (pre-filter only)
_FP_SEED = np.uint64(0x6A09E667F3BCC908)
_FP_MUL = np.uint64(0xD6E8FEB86659FD93)
_FP_SALT = [np.uint64((0x9E3779B97F4A7C15 * (j + 1)) % 2**64) for j in range(KEY_BYTES // 8)]
_FP_ROT, _FP_ROT_BACK = np.uint64(29), np.uint64(35)
_SM1, _SM2 = np.uint64(0xBF58476D1CE4E5B9), np.uint64(0x94D049BB133111EB)
_S30, _S27, _S31 = np.uint64(30), np.uint64(27), np.uint64(31)
_U32 = np.uint64(32)
_LOW32 = np.uint64(0xFFFFFFFF)


# ================================================================================================
# Encoding (own byte encoding of the corpus strings)
# ================================================================================================
def hex_matrix(col, nchars: int, start: int) -> np.ndarray:
    """Bytes of a column of "0x"-prefixed hex strings of exactly `nchars` characters, from character
    `start` on, as an (n, (nchars - start) // 2) uint8 matrix. Case-insensitive. Raises on a null,
    a value of another length, a missing prefix or a character that is not hexadecimal."""
    import pyarrow as pa
    if isinstance(col, pa.ChunkedArray):
        col = col.combine_chunks()
    n = len(col)
    width = (nchars - start) // 2
    if n == 0:
        return np.empty((0, width), dtype=np.uint8)
    if col.null_count:
        raise ValueError("null value in a hex column")
    if pa.types.is_string(col.type):
        otype = np.int32
    elif pa.types.is_large_string(col.type):
        otype = np.int64
    else:
        raise TypeError(f"hex column of type {col.type}")
    bufs = col.buffers()
    offs = np.frombuffer(bufs[1], dtype=otype, count=col.offset + n + 1)[col.offset:]
    if not np.all(np.diff(offs) == nchars):
        raise ValueError(f"hex value that is not {nchars} characters long")
    s0 = int(offs[0])
    raw = np.frombuffer(bufs[2], dtype=np.uint8, count=s0 + n * nchars)[s0:].reshape(n, nchars)
    if not (np.all(raw[:, 0] == 48) and np.all((raw[:, 1] | 32) == 120)):
        raise ValueError("hex value without the 0x prefix")
    nib = _NIB[raw[:, start:]]
    if nib.max() > 15:
        raise ValueError("character that is not hexadecimal")
    return (nib[:, 0::2] << 4) | nib[:, 1::2]


def padded(mat: np.ndarray, width: int) -> np.ndarray:
    """Copy of `mat` (n, w) right-padded with zero bytes to (n, width)."""
    out = np.zeros((len(mat), width), dtype=np.uint8)
    out[:, :mat.shape[1]] = mat
    return out


def fingerprint(key: np.ndarray) -> np.ndarray:
    """64-bit fingerprint of (n, 72) keys. A pre-filter only: it never decides a match."""
    w = np.ascontiguousarray(key).view("<u8")
    h = np.full(len(key), _FP_SEED, dtype=np.uint64)
    for j in range(w.shape[1]):
        h ^= w[:, j] + _FP_SALT[j]
        h = (h << _FP_ROT) | (h >> _FP_ROT_BACK)
        h *= _FP_MUL
    h ^= h >> _S30
    h *= _SM1
    h ^= h >> _S27
    h *= _SM2
    h ^= h >> _S31
    return h


def dense_ids(mat: np.ndarray) -> tuple[np.ndarray, int]:
    """Exact dense ids (0 .. d-1) of the rows of an (n, w) uint8 matrix, w a multiple of 8, in
    lexicographic byte order: each 8-byte column is read as a big-endian word and ranked; the rank of
    the prefix and the rank of the next word are combined order-preservingly and ranked again."""
    n, w = mat.shape
    if w % 8:
        raise ValueError("width must be a multiple of 8")
    if n == 0:
        return np.empty(0, dtype=np.uint64), 0
    if n >= 2**32:
        raise ValueError("too many rows for the rank encoding")
    ids, nd = None, 0
    for j in range(0, w, 8):
        word = np.ascontiguousarray(mat[:, j:j + 8]).view(">u8").ravel().astype(np.uint64)
        uniq, inv = np.unique(word, return_inverse=True)
        inv = inv.ravel().astype(np.uint64)
        if ids is None:
            ids, nd = inv, len(uniq)
        else:
            u2, inv2 = np.unique(ids * np.uint64(len(uniq)) + inv, return_inverse=True)
            ids, nd = inv2.ravel().astype(np.uint64), len(u2)
    return ids, nd


def in_sorted(sorted_arr, x: np.ndarray) -> np.ndarray:
    """Boolean mask: which values of `x` occur in the ascending array `sorted_arr`."""
    if len(sorted_arr) == 0 or len(x) == 0:
        return np.zeros(len(x), dtype=bool)
    i = np.searchsorted(sorted_arr, x)
    i[i == len(sorted_arr)] = len(sorted_arr) - 1
    return np.asarray(sorted_arr[i]) == x


def rows_isin(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Which rows of `a` (n, 20) occur among the rows of `b` (m, 20), by full bytes."""
    if len(a) == 0 or len(b) == 0:
        return np.zeros(len(a), dtype=bool)
    va = np.ascontiguousarray(a).view("V20").ravel()
    vb = np.ascontiguousarray(b).view("V20").ravel()
    return np.isin(va, vb)


def hx(b) -> str:
    return "0x" + bytes(b).hex()


# ================================================================================================
# Shared inputs
# ================================================================================================
def chunk_grid(chain_dir: Path, first: int, end: int) -> list[Path]:
    """Chunk folders that tile [first, end) exactly. Raises on a gap, an overlap, a chunk that
    straddles the window, or a chunk without `_DONE`, `logs.parquet` or `blocks.parquet`."""
    found = []
    for d in sorted(Path(chain_dir).glob("chunk_*")):
        m = re.fullmatch(r"chunk_(\d{12})_(\d{12})", d.name)
        if m:
            found.append((int(m.group(1)), int(m.group(2)), d))
    found.sort()
    inside = [(a, b, d) for a, b, d in found if a < end and b > first]
    if not inside:
        raise FileNotFoundError(f"no chunk of {chain_dir} in [{first}, {end})")
    pos = first
    for a, b, d in inside:
        if a != pos or b > end:
            raise RuntimeError(f"the chunk grid does not tile [{first}, {end}) at {d.name}")
        for f in ("_DONE", "logs.parquet", "blocks.parquet"):
            if not (d / f).exists():
                raise FileNotFoundError(f"{d / f} is missing")
        pos = b
    if pos != end:
        raise RuntimeError(f"the chunk grid ends at {pos}, not at {end}")
    return [d for _, _, d in inside]


def grid_extent(chain_dir: Path) -> tuple[int, int]:
    """(first block, end block) of all chunk folders on disk."""
    spans = []
    for d in Path(chain_dir).glob("chunk_*"):
        m = re.fullmatch(r"chunk_(\d{12})_(\d{12})", d.name)
        if m:
            spans.append((int(m.group(1)), int(m.group(2))))
    if not spans:
        raise FileNotFoundError(f"no chunk under {chain_dir}")
    return min(a for a, _ in spans), max(b for _, b in spans)


def load_registry(chain: str, config: Path | None) -> set[bytes]:
    if str(REPO / "analysis") not in sys.path:
        sys.path.insert(0, str(REPO / "analysis"))
    from src.registry import load_token_registry
    reg = {bytes.fromhex(a.lower().removeprefix("0x"))
           for a in load_token_registry(chain, config).legit_addresses}
    if not reg:
        raise RuntimeError(f"no registry token for {chain}")
    return reg


def load_impersonators(path: Path) -> tuple[set[bytes], set[bytes]]:
    if not Path(path).exists():
        raise FileNotFoundError(f"{path} is missing")
    exact, decorated = set(), set()
    with open(path, newline="") as fh:
        for row in csv.DictReader(fh):
            a = row["address"].strip().lower()
            if not re.fullmatch(r"0x[0-9a-f]{40}", a):
                raise ValueError(f"malformed impersonator address in {path}")
            (exact if row["match"] == "exact" else decorated).add(bytes.fromhex(a[2:]))
    return exact, decorated


def load_exchanges(sql_path: Path) -> np.ndarray:
    """Every address of the pinned Dune list, as a sorted (m, 20) matrix. Raises if the number of
    parsed tuples differs from the number of lines that open a tuple."""
    text = Path(sql_path).read_text()
    tuples = re.findall(r"\(\s*(0x[0-9a-fA-F]{40})\s*,\s*'", text)
    openers = len(re.findall(r"^\s*,?\s*\(0x", text, flags=re.M))
    if not tuples or len(tuples) != openers:
        raise RuntimeError(f"parsed {len(tuples)} exchange tuples from {openers} tuple lines")
    addrs = sorted({bytes.fromhex(a[2:].lower()) for a in tuples})
    return np.array([list(a) for a in addrs], dtype=np.uint8).reshape(-1, 20)


def load_kinds(path: Path) -> dict[str, str]:
    doc = json.loads(Path(path).read_text())
    status = doc["status"]
    bad = {v for v in status.values() if v not in ("a", "c", "i")}
    if bad:
        raise ValueError(f"unknown kind code(s) {sorted(bad)} in {path}")
    return {a.lower(): v for a, v in status.items()}


def parse_timestamps(col) -> np.ndarray:
    """uint64 timestamps from strings that are "0x"-prefixed hex or decimal."""
    import pyarrow as pa
    import pyarrow.compute as pc
    if isinstance(col, pa.ChunkedArray):
        col = col.combine_chunks()
    if col.null_count:
        raise ValueError("null block timestamp")
    out = np.empty(len(col), dtype=np.uint64)
    is_hex = pc.starts_with(col, "0x")
    mask = is_hex.to_numpy(zero_copy_only=False)
    if mask.any():
        body = pc.utf8_slice_codeunits(col.filter(is_hex), 2)
        if pc.max(pc.utf8_length(body)).as_py() > 16:
            raise ValueError("hex timestamp longer than 64 bits")
        b = hex_matrix(pc.binary_join_element_wise("0x", pc.utf8_lpad(body, 16, "0"), ""), 18, 2)
        out[mask] = np.ascontiguousarray(b).view(">u8").ravel()
    if (~mask).any():
        out[~mask] = pc.cast(col.filter(pc.invert(is_hex)), pa.uint64()).to_numpy()
    return out


def load_timestamps(chunks: list[Path], first: int, end: int) -> np.ndarray:
    """Dense uint32 timestamp per block of [first, end); TS_MISSING where blocks.parquet has none.
    Raises on a block outside its chunk, a conflicting duplicate, or a timestamp >= 2**32 - 1."""
    import pyarrow.parquet as pq
    ts = np.full(end - first, TS_MISSING, dtype=np.uint32)
    for d in chunks:
        a, b = (int(x) for x in d.name.split("_")[1:])
        t = pq.read_table(d / "blocks.parquet", columns=["number", "timestamp"])
        num = t.column("number").to_numpy().astype(np.int64)
        val = parse_timestamps(t.column("timestamp"))
        if len(num) and (num.min() < a or num.max() >= b):
            raise RuntimeError(f"{d.name}: a block outside the chunk in blocks.parquet")
        if len(val) and val.max() >= int(TS_MISSING):
            raise RuntimeError(f"{d.name}: timestamp out of range")
        order = np.argsort(num, kind="stable")
        n_s, v_s = num[order], val[order]
        if np.any((n_s[1:] == n_s[:-1]) & (v_s[1:] != v_s[:-1])):
            raise RuntimeError(f"{d.name}: conflicting timestamps for one block")
        idx = num - first
        old = ts[idx]
        if np.any((old != TS_MISSING) & (old != val.astype(np.uint32))):
            raise RuntimeError(f"{d.name}: conflicting timestamps for one block")
        ts[idx] = val.astype(np.uint32)
    return ts


def ts_lookup(ts: np.ndarray, first: int, blocks: np.ndarray) -> np.ndarray:
    idx = blocks.astype(np.int64) - first
    if len(idx) and (idx.min() < 0 or idx.max() >= len(ts)):
        raise RuntimeError("a block outside the window")
    v = ts[idx]
    if np.any(v == TS_MISSING):
        raise RuntimeError(f"{int(np.sum(v == TS_MISSING))} transfer rows in blocks without a timestamp")
    return v.astype(np.int64)


# ================================================================================================
# Corpus passes (run in worker processes)
# ================================================================================================
KEY_COLUMNS = ["address", "data", "topic1", "topic2"]


def _worker_init() -> None:
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)


def _row_groups(path: str, columns: list[str]):
    """(rows, rows whose data is not "0x", table of the ERC-20-shaped rows) per row group."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq
    pf = pq.ParquetFile(path)
    for g in range(pf.num_row_groups):
        t = pf.read_row_group(g, columns=columns, use_threads=False)
        data = t.column("data")
        nonempty = int(pc.sum(pc.not_equal(data, "0x")).as_py() or 0)
        shaped = pc.and_(pc.equal(pc.utf8_length(data), 66),
                         pc.and_(pc.is_valid(t.column("topic1")), pc.is_valid(t.column("topic2"))))
        yield t.num_rows, nonempty, t.filter(shaped)


def _keys(t) -> np.ndarray:
    key = np.empty((t.num_rows, KEY_BYTES), dtype=np.uint8)
    key[:, 0:20] = hex_matrix(t.column("address"), 42, 2)
    key[:, 20:40] = hex_matrix(t.column("topic1"), 66, 26)
    key[:, 40:72] = hex_matrix(t.column("data"), 66, 2)
    return key


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 24), b""):
            h.update(block)
    return h.hexdigest()


def _source_id(logs: str) -> str:
    st = os.stat(logs)
    return f"{logs}|{st.st_size}|{int(st.st_mtime)}"


def _done(out: Path, stage: str, digest: str):
    """Stats of a finished stage of a chunk if its marker matches `digest`, else None."""
    m = out / f"{stage}.json"
    if not m.exists():
        return None
    d = json.loads(m.read_text())
    return d["stats"] if d.get("digest") == digest else None


def _mark(out: Path, stage: str, digest: str, stats: dict) -> None:
    tmp = out / f"{stage}.json.tmp"
    tmp.write_text(json.dumps({"digest": digest, "stats": stats}))
    os.replace(tmp, out / f"{stage}.json")


def pass1_chunk(job: dict) -> dict:
    """Fingerprint counts of one chunk: sorted distinct fingerprints and their row counts."""
    out = Path(job["out"])
    out.mkdir(parents=True, exist_ok=True)
    digest = _source_id(job["logs"])
    if job["resume"] and (s := _done(out, "pass1", digest)) is not None:
        return s
    fps, rows, nonempty, shaped = [], 0, 0, 0
    for nr, ne, t in _row_groups(job["logs"], KEY_COLUMNS):
        rows, nonempty, shaped = rows + nr, nonempty + ne, shaped + t.num_rows
        if t.num_rows:
            fps.append(fingerprint(_keys(t)))
    fp = np.concatenate(fps) if fps else np.empty(0, dtype=np.uint64)
    uniq, cnt = np.unique(fp, return_counts=True)
    np.save(out / "fp.npy", uniq)
    np.save(out / "count.npy", cnt.astype(np.uint32))
    stats = {"rows": rows, "nonempty": nonempty, "shaped": shaped, "distinct_fp": int(len(uniq))}
    _mark(out, "pass1", digest, stats)
    return stats


def _expected_rows(p1_dir: Path, wanted) -> int:
    """Rows of a chunk whose fingerprint is in `wanted`, from the pass-1 counts."""
    u = np.load(p1_dir / "fp.npy", mmap_mode="r")
    c = np.load(p1_dir / "count.npy", mmap_mode="r")
    return int(np.asarray(c)[in_sorted(wanted, np.asarray(u))].sum(dtype=np.uint64))


def pass2_chunk(job: dict) -> dict:
    """Rows of one chunk whose fingerprint passed pass 1, grouped by exact key within the chunk.
    Writes keys.npy (local distinct keys, byte order), counts.npy, lid.npy (local key id per row),
    rcp.npy (recipient bytes per row), blk.npy (block per row)."""
    import pyarrow as pa
    out = Path(job["out"])
    out.mkdir(parents=True, exist_ok=True)
    digest = _source_id(job["logs"]) + "|" + job["cand_digest"]
    if job["resume"] and (s := _done(out, "pass2", digest)) is not None:
        return s
    cand = np.load(job["cand"], mmap_mode="r")
    keys, rcps, blks = [], [], []
    rows = nonempty = shaped = 0
    for nr, ne, t in _row_groups(job["logs"], KEY_COLUMNS + ["block_number"]):
        rows, nonempty, shaped = rows + nr, nonempty + ne, shaped + t.num_rows
        if not t.num_rows:
            continue
        key = _keys(t)
        hit = in_sorted(cand, fingerprint(key))
        if hit.any():
            idx = np.flatnonzero(hit)
            sub = t.take(pa.array(idx))
            keys.append(key[idx])
            rcps.append(hex_matrix(sub.column("topic2"), 66, 26))
            blks.append(sub.column("block_number").to_numpy().astype(np.uint64))
    p1 = json.loads((Path(job["p1"]) / "pass1.json").read_text())["stats"]
    if (rows, nonempty, shaped) != (p1["rows"], p1["nonempty"], p1["shaped"]):
        raise RuntimeError(f"{job['logs']}: pass 2 read other rows than pass 1")
    key = np.concatenate(keys) if keys else np.empty((0, KEY_BYTES), dtype=np.uint8)
    rcp = np.concatenate(rcps) if rcps else np.empty((0, 20), dtype=np.uint8)
    blk = np.concatenate(blks) if blks else np.empty(0, dtype=np.uint64)
    expected = _expected_rows(Path(job["p1"]), cand)
    if expected != len(key):
        raise RuntimeError(f"{job['logs']}: pass 2 extracted {len(key)} rows, pass 1 counted "
                           f"{expected} with a candidate fingerprint")
    lid, nd = dense_ids(key)
    rep = np.empty(nd, dtype=np.int64)
    rep[lid] = np.arange(len(key))
    np.save(out / "keys.npy", key[rep] if nd else key)
    np.save(out / "counts.npy", np.bincount(lid.astype(np.int64), minlength=nd).astype(np.uint64))
    np.save(out / "lid.npy", lid.astype(np.uint32))
    np.save(out / "rcp.npy", rcp)
    np.save(out / "blk.npy", blk)
    stats = {"rows": rows, "nonempty": nonempty, "shaped": shaped, "candidate_rows": int(len(key)),
             "local_keys": int(nd)}
    _mark(out, "pass2", digest, stats)
    return stats


FW_DTYPE = np.dtype([("k", "u1", (KEY_BYTES,)), ("fp", "<u8"), ("c", "u1", (20,)), ("b", "<u8"),
                     ("i", "<u4"), ("tx", "u1", (32,))])
EN_DTYPE = np.dtype([("fp", "<u8"), ("aid", "<u4"), ("r", "u1", (20,)), ("fb", "<u8")])


def pass3_chunk(job: dict) -> dict:
    """Rows of one chunk whose fingerprint equals that of a forward key; full fields kept."""
    import pyarrow as pa
    out = Path(job["out"])
    out.mkdir(parents=True, exist_ok=True)
    digest = _source_id(job["logs"]) + "|" + job["ff_digest"]
    if job["resume"] and (s := _done(out, "pass3", digest)) is not None:
        return s
    ff = np.load(job["ff"], mmap_mode="r")
    parts = []
    rows = nonempty = shaped = 0
    cols = KEY_COLUMNS + ["block_number", "log_index", "transaction_hash"]
    for nr, ne, t in _row_groups(job["logs"], cols):
        rows, nonempty, shaped = rows + nr, nonempty + ne, shaped + t.num_rows
        if not t.num_rows:
            continue
        key = _keys(t)
        fp = fingerprint(key)
        hit = in_sorted(ff, fp)
        if not hit.any():
            continue
        idx = np.flatnonzero(hit)
        sub = t.take(pa.array(idx))
        rec = np.empty(len(idx), dtype=FW_DTYPE)
        rec["k"] = key[idx]
        rec["fp"] = fp[idx]
        rec["c"] = hex_matrix(sub.column("topic2"), 66, 26)
        rec["b"] = sub.column("block_number").to_numpy()
        li = sub.column("log_index").to_numpy()
        if len(li) and li.max() >= 2**32:
            raise RuntimeError("log index beyond 32 bits")
        rec["i"] = li
        rec["tx"] = hex_matrix(sub.column("transaction_hash"), 66, 2)
        parts.append(rec)
    p1 = json.loads((Path(job["p1"]) / "pass1.json").read_text())["stats"]
    if (rows, nonempty, shaped) != (p1["rows"], p1["nonempty"], p1["shaped"]):
        raise RuntimeError(f"{job['logs']}: pass 3 read other rows than pass 1")
    rec = np.concatenate(parts) if parts else np.empty(0, dtype=FW_DTYPE)
    expected = _expected_rows(Path(job["p1"]), ff)
    if expected != len(rec):
        raise RuntimeError(f"{job['logs']}: pass 3 extracted {len(rec)} rows, pass 1 counted "
                           f"{expected} with a forward-key fingerprint")
    np.save(out / "forwards.npy", rec)
    stats = {"rows": rows, "nonempty": nonempty, "shaped": shaped, "forward_candidates": int(len(rec))}
    _mark(out, "pass3", digest, stats)
    return stats


def run_jobs(fn, jobs: list[dict], workers: int) -> list[dict]:
    if workers <= 1:
        return [fn(j) for j in jobs]
    import multiprocessing as mp
    from concurrent.futures import ProcessPoolExecutor
    with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn"),
                             initializer=_worker_init) as pool:
        return list(pool.map(fn, jobs))


# ================================================================================================
# Pass-1 merge, airdrops, forward join
# ================================================================================================
def merge_pass1(p1_dirs: list[Path]) -> tuple[np.ndarray, dict]:
    """Fingerprints counted at least MIN_RECIPIENTS times over the window, ascending."""
    us = [np.load(d / "fp.npy", mmap_mode="r") for d in p1_dirs]
    cs = [np.load(d / "count.npy", mmap_mode="r") for d in p1_dirs]
    edges = np.array([j << 56 for j in range(1, 256)], dtype=np.uint64)
    offs = [np.concatenate([[0], np.searchsorted(u, edges), [len(u)]]) for u in us]
    cand, distinct, total = [], 0, 0
    for j in range(256):
        u = np.concatenate([np.asarray(x[o[j]:o[j + 1]]) for x, o in zip(us, offs)])
        if not len(u):
            continue
        c = np.concatenate([np.asarray(x[o[j]:o[j + 1]]) for x, o in zip(cs, offs)]).astype(np.uint64)
        order = np.argsort(u, kind="stable")
        u, c = u[order], c[order]
        starts = np.flatnonzero(np.r_[True, u[1:] != u[:-1]])
        sums = np.add.reduceat(c, starts)
        distinct += len(starts)
        total += int(sums.sum())
        cand.append(u[starts][sums >= MIN_RECIPIENTS])
    cand = np.concatenate(cand) if cand else np.empty(0, dtype=np.uint64)
    return cand, {"distinct_fingerprints": distinct, "rows_fingerprinted": total,
                  "candidate_fingerprints": int(len(cand))}


def twice_median(group: np.ndarray, vals: np.ndarray, n_groups: int) -> np.ndarray:
    """Twice the numpy median of `vals` per group (groups 0 .. n_groups - 1), exact in integers."""
    counts = np.bincount(group.astype(np.int64), minlength=n_groups)
    if np.any(counts == 0):
        raise RuntimeError("a distribution without a gap")
    if vals.min() < -2**31 or vals.max() >= 2**31:
        raise RuntimeError("gap outside 32 bits")
    packed = (group.astype(np.uint64) << _U32) | (vals + 2**31).astype(np.uint64)
    s = np.sort(packed)
    v = (s & _LOW32).astype(np.int64) - 2**31
    off = np.cumsum(counts) - counts
    return v[off + (counts - 1) // 2] + v[off + counts // 2]


def batch_stats(g: np.ndarray, rcp: np.ndarray, blk: np.ndarray, ts: np.ndarray, first: int) -> dict:
    """Per exact key of a batch (global key ids `g`): rows, distinct recipients, twice the median
    gap in seconds and in blocks; per distinct (key, recipient): first block and a row index."""
    n = len(g)
    if n and (blk.max() >= 2**32 or g.max() >= 2**32):
        raise RuntimeError("block or key id beyond 32 bits")
    order = np.argsort((g << _U32) | blk)
    gs, bs = g[order], blk[order]
    new = np.empty(n, dtype=bool)
    new[0] = True
    new[1:] = gs[1:] != gs[:-1]
    starts = np.flatnonzero(new)
    keys = gs[starts]
    k = len(keys)
    rank = np.cumsum(new) - 1
    sizes = np.diff(np.append(starts, n))
    cont = ~new[1:]
    gap_rank = rank[1:][cont]
    tsv = ts_lookup(ts, first, bs)
    tmb = twice_median(gap_rank, (bs[1:].astype(np.int64) - bs[:-1].astype(np.int64))[cont], k)
    tms = twice_median(gap_rank, (tsv[1:] - tsv[:-1])[cont], k)
    rid, n_r = dense_ids(padded(rcp, 24))
    key_rank = np.empty(n, dtype=np.uint64)
    key_rank[order] = rank.astype(np.uint64)
    pair = key_rank * np.uint64(n_r) + rid
    po = np.argsort(pair)
    ps = pair[po]
    pst = np.flatnonzero(np.r_[True, ps[1:] != ps[:-1]])
    first_blk = np.minimum.reduceat(blk[po], pst)
    p_rank = (ps[pst] // np.uint64(n_r)).astype(np.int64)
    n_rcp = np.bincount(p_rank, minlength=k)
    return {"keys": keys, "rows": sizes, "rcp": n_rcp, "tms": tms, "tmb": tmb,
            "pair_rank": p_rank, "pair_row": po[pst], "first_blk": first_blk}


def find_airdrops(p2_dirs: list[Path], ts: np.ndarray, first: int, batch_rows: int, entries_dir: Path,
                  log) -> tuple[dict, list[Path], dict]:
    """Exact airdrop set of the window; writes the recipient entries (forward keys) per batch."""
    tables = [np.load(d / "keys.npy") for d in p2_dirs]
    counts = [np.load(d / "counts.npy") for d in p2_dirs]
    allk = np.concatenate(tables) if tables else np.empty((0, KEY_BYTES), dtype=np.uint8)
    gids, n_g = dense_ids(allk)
    gcount = np.zeros(n_g, dtype=np.uint64)
    np.add.at(gcount, gids.astype(np.int64), np.concatenate(counts) if counts else np.empty(0, np.uint64))
    gkey = np.empty((n_g, KEY_BYTES), dtype=np.uint8)
    gkey[gids.astype(np.int64)] = allk
    l2g, pos = [], 0
    for t in tables:
        l2g.append(gids[pos:pos + len(t)].astype(np.int64))
        pos += len(t)
    big = np.flatnonzero(gcount >= MIN_RECIPIENTS)
    batches, cur, cur_rows = [], [], 0
    for gid in big:
        r = int(gcount[gid])
        if cur and cur_rows + r > batch_rows:
            batches.append(np.array(cur, dtype=np.int64))
            cur, cur_rows = [], 0
        cur.append(gid)
        cur_rows += r
    if cur:
        batches.append(np.array(cur, dtype=np.int64))
    log(f"{n_g:,} exact candidate keys, {len(big):,} with at least {MIN_RECIPIENTS} rows, "
        f"{len(batches)} batch(es)")
    air = {f: [] for f in ("key", "rows", "rcp", "tms", "tmb")}
    entry_files, aid_next, dist_1000 = [], 0, 0
    entries_dir.mkdir(parents=True, exist_ok=True)
    for bi, batch in enumerate(batches):
        inb = np.zeros(n_g, dtype=bool)
        inb[batch] = True
        gs, rs, bs = [], [], []
        for d, m in zip(p2_dirs, l2g):
            lid = np.load(d / "lid.npy")
            if not len(lid):
                continue
            g = m[lid.astype(np.int64)]
            sel = inb[g]
            if sel.any():
                gs.append(g[sel].astype(np.uint64))
                rs.append(np.load(d / "rcp.npy", mmap_mode="r")[sel])
                bs.append(np.load(d / "blk.npy", mmap_mode="r")[sel])
        g, rcp, blk = np.concatenate(gs), np.concatenate(rs), np.concatenate(bs)
        if len(g) != int(gcount[batch].sum()):
            raise RuntimeError("a batch gathered other rows than the key counts")
        st = batch_stats(g, rcp, blk, ts, first)
        enough = st["rcp"] >= MIN_RECIPIENTS
        dist_1000 += int(enough.sum())
        pri = enough & (st["tms"] <= PRIMARY_TWICE_MEDIAN_SECONDS_MAX)
        lit = enough & (st["tmb"] < LITERAL_TWICE_MEDIAN_BLOCKS_BELOW)
        sel = np.flatnonzero(pri | lit)
        aid_of_rank = np.full(len(st["keys"]), -1, dtype=np.int64)
        aid_of_rank[sel] = aid_next + np.arange(len(sel))
        aid_next += len(sel)
        kg = st["keys"][sel].astype(np.int64)
        air["key"].append(gkey[kg])
        air["rows"].append(st["rows"][sel])
        air["rcp"].append(st["rcp"][sel])
        air["tms"].append(st["tms"][sel])
        air["tmb"].append(st["tmb"][sel])
        take = aid_of_rank[st["pair_rank"]] >= 0
        aid = aid_of_rank[st["pair_rank"][take]]
        r_bytes = rcp[st["pair_row"][take]]
        key_of = gkey[st["keys"][st["pair_rank"][take]].astype(np.int64)]
        fk = np.empty((len(aid), KEY_BYTES), dtype=np.uint8)
        fk[:, 0:20] = key_of[:, 0:20]
        fk[:, 20:40] = r_bytes
        fk[:, 40:72] = key_of[:, 40:72]
        en = np.empty(len(aid), dtype=EN_DTYPE)
        en["fp"] = fingerprint(fk)
        en["aid"] = aid
        en["r"] = r_bytes
        en["fb"] = st["first_blk"][take]
        en = en[np.argsort(en["fp"], kind="stable")]
        f = entries_dir / f"entries_{bi:04d}.npy"
        np.save(f, en)
        entry_files.append(f)
        log(f"batch {bi + 1}/{len(batches)}: {len(g):,} rows, {len(sel):,} airdrops", flush=True)
    airdrops = {k: (np.concatenate(v) if v else None) for k, v in air.items()}
    if airdrops["key"] is None:
        airdrops = {"key": np.empty((0, KEY_BYTES), np.uint8), "rows": np.empty(0, np.int64),
                    "rcp": np.empty(0, np.int64), "tms": np.empty(0, np.int64),
                    "tmb": np.empty(0, np.int64)}
    airdrops["pri"] = airdrops["tms"] <= PRIMARY_TWICE_MEDIAN_SECONDS_MAX
    airdrops["lit"] = airdrops["tmb"] < LITERAL_TWICE_MEDIAN_BLOCKS_BELOW
    stats = {"exact_candidate_keys": int(n_g), "keys_with_1000_rows": int(len(big)),
             "distributions_with_1000_recipients": dist_1000, "batches": len(batches),
             "airdrops_either_rule": int(aid_next)}
    return airdrops, entry_files, stats


def join_forwards(p3_dirs: list[Path], entry_files: list[Path], airdrops: dict) -> tuple[dict, dict]:
    """(forward row, airdrop) pairs whose full forward key matches exactly, at or after the
    recipient's first receipt of that airdrop."""
    tok, amt = airdrops["key"][:, 0:20], airdrops["key"][:, 40:72]
    ents = [np.load(f, mmap_mode="r") for f in entry_files]
    out = {f: [] for f in ("aid", "r", "c", "tx", "i", "b")}
    before_cutoff = fp_pairs = candidates = 0
    for d in p3_dirs:
        fw = np.load(d / "forwards.npy", mmap_mode="r")
        candidates += len(fw)
        for s in range(0, len(fw), JOIN_STEP):
            part = np.asarray(fw[s:s + JOIN_STEP])
            for e in ents:
                efp = e["fp"]
                lo = np.searchsorted(efp, part["fp"], "left")
                hi = np.searchsorted(efp, part["fp"], "right")
                cnt = hi - lo
                tot = int(cnt.sum())
                if not tot:
                    continue
                fp_pairs += tot
                ri = np.repeat(np.arange(len(part)), cnt)
                ei = np.repeat(lo, cnt) + (np.arange(tot) - np.repeat(np.cumsum(cnt) - cnt, cnt))
                ent = np.asarray(e[ei])
                k = part["k"][ri]
                aid = ent["aid"].astype(np.int64)
                exact = (np.all(k[:, 20:40] == ent["r"], axis=1) & np.all(k[:, 0:20] == tok[aid], axis=1)
                         & np.all(k[:, 40:72] == amt[aid], axis=1))
                before_cutoff += int(exact.sum())
                ok = exact & (part["b"][ri] >= ent["fb"])
                j = ri[ok]
                out["aid"].append(aid[ok])
                out["r"].append(k[ok][:, 20:40])
                out["c"].append(part["c"][j])
                out["tx"].append(part["tx"][j])
                out["i"].append(part["i"][j])
                out["b"].append(part["b"][j])
    pairs = {f: (np.concatenate(v) if v else None) for f, v in out.items()}
    if pairs["aid"] is None:
        pairs = {"aid": np.empty(0, np.int64), "r": np.empty((0, 20), np.uint8),
                 "c": np.empty((0, 20), np.uint8), "tx": np.empty((0, 32), np.uint8),
                 "i": np.empty(0, np.uint32), "b": np.empty(0, np.uint64)}
    return pairs, {"forward_candidate_rows": candidates, "fingerprint_pairs": fp_pairs,
                   "exact_pairs_before_cutoff": before_cutoff}


# ================================================================================================
# Aggregation, entities, evidence
# ================================================================================================
def aggregate(aid: np.ndarray, rid: np.ndarray, cid: np.ndarray, mask: np.ndarray, n_addr: int) -> dict:
    """Aggregations (airdrop, collector) with at least AGG_MIN distinct recipients among the rows
    in `mask`; the rows in them; the distinct links (r, c) as codes r * n_addr + c, ascending."""
    na = np.uint64(n_addr)
    idx = np.flatnonzero(mask)
    row_qual = np.zeros(len(aid), dtype=bool)
    if not len(idx):
        return {"aggregations": 0, "row_qual": row_qual, "links": np.empty(0, np.uint64)}
    a, r, c = aid[idx].astype(np.uint64), rid[idx].astype(np.uint64), cid[idx].astype(np.uint64)
    _, ai = np.unique(a * na + c, return_inverse=True)
    ai = ai.ravel().astype(np.uint64)
    tri = np.unique(ai * na + r)
    per_agg = np.bincount((tri // na).astype(np.int64), minlength=int(ai.max()) + 1)
    qual = per_agg >= AGG_MIN
    row_qual[idx] = qual[ai.astype(np.int64)]
    q = row_qual[idx]
    links = np.unique(r[q] * na + c[q])
    return {"aggregations": int(qual.sum()), "row_qual": row_qual, "links": links}


def cluster(links: np.ndarray, n_addr: int) -> dict:
    """Entities of a set of links; counts on the kept output (entities of at most ENTITY_MAX)."""
    from scipy.sparse import coo_matrix
    from scipy.sparse.csgraph import connected_components
    na = np.uint64(n_addr)
    empty = {f: 0 for f in ARM_FIELDS}
    if not len(links):
        empty.update(links_kept_codes=np.empty(0, np.uint64), addresses_kept=np.empty(0, np.int64),
                     entity_sets=set(), largest_entity_all=0)
        return empty
    r, c = (links // na).astype(np.int64), (links % na).astype(np.int64)
    nodes, inv = np.unique(np.concatenate([r, c]), return_inverse=True)
    m = len(links)
    graph = coo_matrix((np.ones(m, dtype=np.int8), (inv[:m], inv[m:])), shape=(len(nodes), len(nodes)))
    _, labels = connected_components(graph, directed=False)
    sizes = np.bincount(labels)
    kept_comp = sizes <= ENTITY_MAX
    node_kept = kept_comp[labels]
    kept_sizes = sizes[kept_comp]
    order = np.lexsort((nodes, labels))
    order = order[node_kept[order]]
    lab, nod = labels[order], nodes[order]
    cuts = np.flatnonzero(np.r_[True, lab[1:] != lab[:-1]])
    ent = {tuple(x) for x in np.split(nod, cuts[1:])} if len(nod) else set()
    return {"candidate_links": m,
            "links_kept": int(node_kept[inv[:m]].sum()),
            "addresses": int(node_kept.sum()),
            "entities": int(kept_comp.sum()),
            "entities_of_two": int((kept_sizes == 2).sum()),
            "entities_of_three_to_ten": int(((kept_sizes >= 3) & (kept_sizes <= 10)).sum()),
            "entities_over_ten": int((kept_sizes > 10).sum()),
            "largest_entity": int(kept_sizes.max()) if len(kept_sizes) else 0,
            "entities_set_aside": int((~kept_comp).sum()),
            "addresses_set_aside": int(sizes[~kept_comp].sum()),
            "largest_entity_all": int(sizes.max()),
            "links_kept_codes": links[node_kept[inv[:m]]],
            "addresses_kept": nodes[node_kept],
            "entity_sets": ent}


def arm_result(agg: dict, n_addr: int) -> dict:
    res = cluster(agg["links"], n_addr)
    res["aggregations"] = agg["aggregations"]
    res["candidate_links"] = int(len(agg["links"]))
    return res


def compare_arms(a: dict, b: dict) -> dict:
    """Kept-output comparison of two arms with the reading of design section 3.5."""
    pa_, pb = a["links_kept_codes"], b["links_kept_codes"]
    both_p = len(np.intersect1d(pa_, pb, assume_unique=True))
    aa, ab = a["addresses_kept"], b["addresses_kept"]
    both_a = len(np.intersect1d(aa, ab, assume_unique=True))
    ea, eb = len(a["entity_sets"]), len(b["entity_sets"])
    ident = len(a["entity_sets"] & b["entity_sets"])
    res = {"pairs_only_in_first": len(pa_) - both_p, "pairs_only_in_second": len(pb) - both_p,
           "pairs_in_both": both_p,
           "addresses_only_in_first": len(aa) - both_a, "addresses_only_in_second": len(ab) - both_a,
           "addresses_in_both": both_a, "entities_first": ea, "entities_second": eb,
           "entities_identical": ident}
    up = len(pa_) + len(pb) - both_p
    ua = len(aa) + len(ab) - both_a
    ue = ea + eb - ident
    shares = {"pairs_differing_share": (len(pa_) + len(pb) - 2 * both_p) / up if up else None,
              "addresses_differing_share": (len(aa) + len(ab) - 2 * both_a) / ua if ua else None,
              "entities_differing_share": (ea + eb - 2 * ident) / ue if ue else None}
    if any(v is None for v in shares.values()):
        res["reading"] = "undefined (empty denominator)"
        return res, shares
    top = max(shares.values())
    res["reading"] = "moves" if top >= MOVES else ("barely" if top < BARELY else "small")
    return res, shares


def e10_verdict(lower: str, upper: str) -> str:
    """E10-L: "moves" if the lower bound moves; NOT_ATTRIBUTED if only the upper bound moves;
    otherwise the upper bound's reading."""
    if lower == "moves":
        return "moves"
    return NOT_ATTRIBUTED if upper == "moves" else upper


def norm_receipt(entry: dict) -> dict:
    """A cached reduced receipt with normalised types: from, to (None or lower case) and the set of
    transfers as tuples (log index, token, from, to, value hex)."""
    rec = entry["receipt"]
    transfers = []
    for t in rec.get("transfers") or []:
        li = int(t[0], 16) if isinstance(t[0], str) else int(t[0])
        transfers.append((li, t[1].lower(), t[2].lower(), t[3].lower(), t[4].lower()))
    to = rec.get("to")
    return {"from": (rec.get("from") or "").lower(), "to": to.lower() if to else None,
            "transfers": transfers}


def record_kind(registry: bool, zero: bool, record: tuple, r_hex: str, token_hex: str, receipt) -> str:
    """Evidence kind of one forwarding record (design section 3.4), first rule that applies."""
    if registry and not zero:
        return "registry_positive"
    if receipt is None or record not in set(receipt["transfers"]):
        return "no_receipt"
    if receipt["from"] == r_hex:
        return "owner_sent"
    if receipt["to"] == r_hex:
        return "owner_code"
    if not registry:
        return "emitter_controlled"
    positive_out = any(t[1] == token_hex and t[2] == r_hex and int(t[4], 16) > 0
                       for t in receipt["transfers"])
    return "unexplained" if positive_out else "stranger_zero_transfer"


def link_class(kinds) -> str:
    kinds = list(kinds)
    if any(k in OWNER_KINDS for k in kinds):
        return "owner_caused"
    if "no_receipt" in kinds:
        return "incomplete"
    if kinds and all(k == "stranger_zero_transfer" for k in kinds):
        return "forged"
    return "unresolved"


def load_receipts(path: Path, wanted: set[str]) -> tuple[dict, dict, dict]:
    """(tx -> normalised receipt, tx -> set of endpoints that served it, counts) for the wanted
    transactions. Raises when two entries for one transaction disagree or an entry is for another
    hash than its key."""
    if not Path(path).exists():
        raise FileNotFoundError(f"{path} is missing")
    got, eps = {}, defaultdict(set)
    lines = dup = null = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            lines += 1
            d = json.loads(line)
            tx = d["tx"].lower()
            if tx not in wanted:
                continue
            if d.get("receipt") is None:                 # a lookup without an answer: missing
                null += 1
                continue
            rec = norm_receipt(d)
            rec["transfers"] = sorted(rec["transfers"])
            if tx in got:
                dup += 1
                if got[tx] != rec:
                    raise RuntimeError("two cached receipts of one transaction disagree")
            got[tx] = rec
            eps[tx].add(str(d.get("endpoint", "")))
    return got, eps, {"cache_lines": lines, "wanted": len(wanted), "found": len(got),
                      "duplicate_entries": dup, "entries_without_a_receipt": null}


def attribute(pairs: dict, airdrops: dict, sets: dict, kinds_path: Path, receipts_path: Path, log) -> dict:
    """Everything after the join: collector rules, kinds, arms, evidence, classes, comparisons."""
    aid_all = pairs["aid"].astype(np.int64)
    matched = len(aid_all)
    c_all, r_all = pairs["c"], pairs["r"]
    zero_c = ~c_all.any(axis=1)
    self_c = np.all(c_all == r_all, axis=1)
    exch_c = rows_isin(c_all, sets["exchanges"])
    keep = ~zero_c & ~self_c & ~exch_c
    aid = aid_all[keep]
    r_b, c_b, tx_b, li, blk = r_all[keep], c_all[keep], pairs["tx"][keep], pairs["i"][keep], pairs["b"][keep]
    m = len(aid)
    both = np.concatenate([r_b, c_b])
    ids, n_addr = dense_ids(padded(both, 24))
    if n_addr >= 2**31 or len(airdrops["rows"]) >= 2**31 or m >= 2**31:
        raise RuntimeError("too many addresses, airdrops or rows for the 64-bit codes")
    addr = np.empty((n_addr, 20), dtype=np.uint8)
    addr[ids.astype(np.int64)] = both
    rid, cid = ids[:m].astype(np.int64), ids[m:].astype(np.int64)
    n_air = len(airdrops["rows"])
    tok_b, amt_b = airdrops["key"][:, 0:20], airdrops["key"][:, 40:72]
    reg = np.array([bytes(t) in sets["registry"] for t in tok_b], dtype=bool)
    exa = np.array([bytes(t) in sets["exact"] for t in tok_b], dtype=bool)
    dec = np.array([bytes(t) in sets["decorated"] for t in tok_b], dtype=bool)
    pos = amt_b.any(axis=1) if n_air else np.zeros(0, dtype=bool)
    pri, lit = airdrops["pri"], airdrops["lit"]

    # collectors looked up: aggregations over airdrops of either rule, before the kind filter
    any_rule = aggregate(aid, rid, cid, (pri | lit)[aid], n_addr)
    looked = np.unique(cid[any_rule["row_qual"]])
    kind_of = load_kinds(kinds_path)
    hexes = [hx(addr[x]) for x in looked]
    missing = [h for h in hexes if h not in kind_of]
    if missing:
        raise LookupError(f"{len(missing)} looked-up collector(s) have no kind in {kinds_path}")
    active = np.zeros(n_addr, dtype=bool)
    active[looked[np.array([kind_of[h] == "a" for h in hexes], dtype=bool)]] = True

    act = active[cid]
    arm_masks = {"raw": pri[aid] & act,
                 "moderate": pri[aid] & act & pos[aid] & ~exa[aid] & ~dec[aid],
                 "strict": pri[aid] & act & pos[aid] & reg[aid]}
    aggs = {k: aggregate(aid, rid, cid, v, n_addr) for k, v in arm_masks.items()}
    lit_agg = aggregate(aid, rid, cid, lit[aid] & act, n_addr)

    # evidence: distinct records of raw's qualifying aggregations
    raw_rows = np.flatnonzero(aggs["raw"]["row_qual"])
    rec_mat = np.zeros((len(raw_rows), 40), dtype=np.uint8)
    rec_mat[:, 0:32] = tx_b[raw_rows]
    rec_mat[:, 32:36] = li[raw_rows].astype(">u4").view(np.uint8).reshape(-1, 4)
    rec_id, n_rec = dense_ids(rec_mat)
    rep = np.empty(n_rec, dtype=np.int64)
    rep[rec_id.astype(np.int64)] = raw_rows
    # one record is one corpus row: its link, token and amount must not vary
    first = rep[rec_id.astype(np.int64)]
    if np.any(rid[raw_rows] != rid[first]) or np.any(cid[raw_rows] != cid[first]) or \
            np.any(np.any(airdrops["key"][aid[raw_rows]][:, [*range(20), *range(40, 72)]]
                          != airdrops["key"][aid[first]][:, [*range(20), *range(40, 72)]], axis=1)):
        raise RuntimeError("one (transaction, log index) with two different contents")
    rec_reg = reg[aid[rep]]
    rec_zero = ~pos[aid[rep]]
    need = {hx(tx_b[x]) for x, rg, z in zip(rep, rec_reg, rec_zero) if not (rg and not z)}
    receipts, endpoints, rstats = load_receipts(receipts_path, need)
    kinds_of_rec = []
    link_kinds = defaultdict(list)
    na = np.uint64(n_addr)
    rec_link = rid[rep].astype(np.uint64) * na + cid[rep].astype(np.uint64)
    details = []
    for j, x in enumerate(rep):
        tx = hx(tx_b[x])
        r_hex, c_hex = hx(r_b[x]), hx(c_b[x])
        token_hex, value_hex = hx(tok_b[aid[x]]), hx(amt_b[aid[x]])
        record = (int(li[x]), token_hex, r_hex, c_hex, value_hex)
        k = record_kind(bool(rec_reg[j]), bool(rec_zero[j]), record, r_hex, token_hex, receipts.get(tx))
        kinds_of_rec.append(k)
        link_kinds[int(rec_link[j])].append(k)
        details.append((tx, record, bool(rec_reg[j]), bool(rec_zero[j])))
    by_kind = Counter(kinds_of_rec)
    raw_links = aggs["raw"]["links"]
    cls = {code: link_class(link_kinds[int(code)]) for code in raw_links}
    by_class = Counter(cls.values())

    # attribution arms: classes removed from raw's qualifying aggregations
    row_code = rid.astype(np.uint64) * na + cid.astype(np.uint64)
    code_arr = np.array(sorted(cls), dtype=np.uint64)
    cls_arr = np.array([cls[int(c)] for c in code_arr]) if len(code_arr) else np.empty(0, dtype="<U12")
    row_cls = np.full(m, "", dtype="<U12")
    rq = aggs["raw"]["row_qual"]
    if len(code_arr):
        row_cls[rq] = cls_arr[np.searchsorted(code_arr, row_code[rq])]
    aggs["no_forged"] = aggregate(aid, rid, cid, rq & (row_cls != "forged"), n_addr)
    aggs["owner_caused"] = aggregate(aid, rid, cid, rq & (row_cls == "owner_caused"), n_addr)

    arms = {k: arm_result(v, n_addr) for k, v in aggs.items()}
    literal = arm_result(lit_agg, n_addr)
    comparisons, shares = {}, {}
    for name, (x, y) in COMPARISONS.items():
        comparisons[name], shares[name] = compare_arms(arms[x], arms[y])
    verdict = e10_verdict(comparisons["raw_vs_no_forged"]["reading"],
                          comparisons["raw_vs_owner_caused"]["reading"])

    # part 2 selection: kept raw links that are forged, or owner_caused with no registry_positive
    kept_raw = set(int(c) for c in arms["raw"]["links_kept_codes"])
    check_links = {c for c in kept_raw
                   if cls[c] == "forged" or (cls[c] == "owner_caused"
                                             and "registry_positive" not in link_kinds[c]
                                             and any(k in ("owner_sent", "owner_code") for k in link_kinds[c]))}
    checks = [dict(tx=d[0], record=d[1], registry=d[2], zero=d[3], kind=k, link_class=cls[int(lc)])
              for d, k, lc in zip(details, kinds_of_rec, rec_link)
              if int(lc) in check_links and d[0] in receipts]

    def fields(a: dict) -> dict:
        return {f: a[f] for f in ARM_FIELDS}

    out = {
        "forward_records": {"matched": matched, "after_collector_rules": m},
        "collectors": {"looked_up": int(len(looked)), "active_eoa": int(active.sum())},
        "arms": {k: fields(arms[k]) for k in ("raw", "moderate", "strict", "no_forged", "owner_caused")},
        "literal_variant_raw": fields(literal),
        "records_by_kind": {k: by_kind.get(k, 0) for k in KINDS},
        "candidate_links_by_class": {k: by_class.get(k, 0) for k in LINK_CLASSES},
        "comparisons": comparisons,
        "readings": {"E10_L_verdict": verdict},
    }
    diag = {"collector_rules": {"zero_address": int(zero_c.sum()), "same_as_recipient": int(self_c.sum()),
                                "exchange": int(exch_c.sum())},
            "kinds_of_looked_up": dict(Counter(kind_of[h] for h in hexes)),
            "shares": shares,
            "largest_entity_including_set_aside": {k: arms[k]["largest_entity_all"] for k in arms},
            "literal_largest_entity_including_set_aside": literal["largest_entity_all"],
            "records": int(n_rec), "receipts": rstats,
            "part2_links": len(check_links), "part2_records": len(checks),
            "part2_links_by_class": dict(Counter(cls[c] for c in check_links))}
    return {"counts": out, "diagnostics": diag, "checks": checks, "endpoints": endpoints,
            "receipts": receipts}


def airdrop_counts(airdrops: dict, sets: dict) -> dict:
    tok = airdrops["key"][:, 0:20]
    cls = []
    for t in tok:
        b = bytes(t)
        cls.append("registry" if b in sets["registry"] else "exact_impersonator" if b in sets["exact"]
                   else "decorated_impersonator" if b in sets["decorated"] else "other")
    cls = np.array(cls, dtype="<U24")
    pri, lit = airdrops["pri"], airdrops["lit"]
    zero = ~airdrops["key"][:, 40:72].any(axis=1)
    return {"primary": int(pri.sum()), "literal": int(lit.sum()), "both": int((pri & lit).sum()),
            "primary_zero_amount": int((pri & zero).sum()),
            "primary_by_token_class": {c: int((pri & (cls == c)).sum()) for c in TOKEN_CLASSES},
            "literal_by_token_class": {c: int((lit & (cls == c)).sum()) for c in TOKEN_CLASSES},
            "primary_recipients": int(airdrops["rcp"][pri].sum())}


# ================================================================================================
# Part 1 driver
# ================================================================================================
def guard_drive(p: Path) -> Path:
    p = Path(p).resolve()
    if not str(p).startswith(DRIVE):
        raise RuntimeError(f"{p} is not on {DRIVE}; every write must stay on the external drive")
    return p


def recount(cfg: dict, log=print) -> dict:
    """Part 1. `cfg` keys: chain, first, end, pilot, corpus_dir, registry_config, fake_csv,
    exchange_sql, kinds, receipts, detection, scratch, workers, batch_rows, resume, min_free_gb."""
    t0 = time.time()
    workers = int(cfg["workers"])
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"workers must be between 1 and {MAX_WORKERS}")
    chunks = chunk_grid(Path(cfg["corpus_dir"]), cfg["first"], cfg["end"])
    if not cfg["pilot"]:
        ext = grid_extent(Path(cfg["corpus_dir"]))
        if ext != (cfg["first"], cfg["end"]):
            raise RuntimeError(f"a run of record must cover every chunk on disk {ext}, not "
                               f"[{cfg['first']}, {cfg['end']})")
    registry = load_registry(cfg["chain"], cfg.get("registry_config"))
    exact, decorated = load_impersonators(Path(cfg["fake_csv"]))
    if registry & exact or registry & decorated or exact & decorated:
        raise RuntimeError("registry, exact and decorated token sets overlap")
    sets = {"registry": registry, "exact": exact, "decorated": decorated,
            "exchanges": load_exchanges(Path(cfg["exchange_sql"]))}
    for p in (cfg["kinds"], cfg["receipts"]):
        if not Path(p).exists():
            raise FileNotFoundError(f"{p} is missing")
    scratch = guard_drive(Path(cfg["scratch"]))
    if scratch.exists() and not cfg["resume"]:
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    import pyarrow.parquet as pq
    rows_meta = sum(pq.ParquetFile(c / "logs.parquet").metadata.num_rows for c in chunks)
    free = shutil.disk_usage(scratch).free
    need = 12 * rows_meta + cfg["min_free_gb"] * 2**30
    if free < need:
        raise RuntimeError(f"{free / 2**30:.0f} GiB free under {scratch}, {need / 2**30:.0f} GiB needed")
    log(f"{cfg['chain']} [{cfg['first']}, {cfg['end']}): {len(chunks)} chunks, {rows_meta:,} rows, "
        f"{free / 2**30:.0f} GiB free", flush=True)
    timing = {}

    names = [c.name for c in chunks]
    p1 = [scratch / "pass1" / n for n in names]
    s1 = run_jobs(pass1_chunk, [{"logs": str(c / "logs.parquet"), "out": str(o), "resume": cfg["resume"]}
                                for c, o in zip(chunks, p1)], workers)
    nonempty = sum(s["nonempty"] for s in s1)
    shaped = sum(s["shaped"] for s in s1)
    detection = None
    if not cfg["pilot"]:
        detection = json.loads(Path(cfg["detection"]).read_text())["total_erc20_transfers"]
        if nonempty != detection:
            raise RuntimeError(f"{nonempty:,} rows with data, total_erc20_transfers is {detection:,}")
    cand, merge = merge_pass1(p1)
    np.save(scratch / "cand.npy", cand)
    timing["pass1"] = round(time.time() - t0)
    log(f"pass 1: {shaped:,} shaped rows, {merge['candidate_fingerprints']:,} candidate "
        f"fingerprints ({timing['pass1']} s)", flush=True)

    p2 = [scratch / "pass2" / n for n in names]
    cd = _sha256(scratch / "cand.npy")
    s2 = run_jobs(pass2_chunk, [{"logs": str(c / "logs.parquet"), "out": str(o), "p1": str(q),
                                 "cand": str(scratch / "cand.npy"), "cand_digest": cd,
                                 "resume": cfg["resume"]} for c, o, q in zip(chunks, p2, p1)], workers)
    timing["pass2"] = round(time.time() - t0) - timing["pass1"]
    ts = load_timestamps(chunks, cfg["first"], cfg["end"])
    airdrops, entry_files, astats = find_airdrops(p2, ts, cfg["first"], cfg["batch_rows"],
                                                  scratch / "entries", log)
    del ts
    if entry_files:
        ff = np.unique(np.concatenate([np.load(f, mmap_mode="r")["fp"] for f in entry_files]))
    else:
        ff = np.empty(0, dtype=np.uint64)
    np.save(scratch / "ff.npy", ff)
    timing["airdrops"] = round(time.time() - t0) - sum(timing.values())
    log(f"airdrops: {astats['airdrops_either_rule']:,} under either rule, {len(ff):,} forward-key "
        f"fingerprints", flush=True)

    p3 = [scratch / "pass3" / n for n in names]
    fd = _sha256(scratch / "ff.npy")
    s3 = run_jobs(pass3_chunk, [{"logs": str(c / "logs.parquet"), "out": str(o), "p1": str(q),
                                 "ff": str(scratch / "ff.npy"), "ff_digest": fd,
                                 "resume": cfg["resume"]} for c, o, q in zip(chunks, p3, p1)], workers)
    pairs, jstats = join_forwards(p3, entry_files, airdrops)
    timing["pass3_and_join"] = round(time.time() - t0) - sum(timing.values())
    log(f"forwards: {jstats['forward_candidate_rows']:,} candidate rows, {len(pairs['aid']):,} joined "
        f"records", flush=True)

    att = attribute(pairs, airdrops, sets, Path(cfg["kinds"]), Path(cfg["receipts"]), log)
    timing["attribution"] = round(time.time() - t0) - sum(timing.values())
    counts = {"airdrops": airdrop_counts(airdrops, sets), **att["counts"]}
    used = sum(f.stat().st_size for f in scratch.rglob("*") if f.is_file())
    diag = {"window": [cfg["first"], cfg["end"]], "pilot": cfg["pilot"], "chunks": len(chunks),
            "rows": sum(s["rows"] for s in s1), "rows_with_data": nonempty,
            "total_erc20_transfers": detection, "erc20_shaped_rows": shaped,
            "pass2_rows_equal_pass1": True, "pass3_rows_equal_pass1": True,
            "pass1": merge, "candidate_rows": sum(s["candidate_rows"] for s in s2),
            "airdrop_step": astats, "join": jstats,
            "matched_primary_airdrops": int(airdrops["pri"][pairs["aid"].astype(np.int64)].sum())
            if len(pairs["aid"]) else 0,
            "inputs": {"registry_tokens": len(registry), "exact_impersonators": len(exact),
                       "decorated_impersonators": len(decorated),
                       "exchange_addresses": int(len(sets["exchanges"]))},
            "scratch_bytes": used, "seconds": timing, **att["diagnostics"]}
    return {"counts": counts, "diagnostics": diag, "checks": att["checks"],
            "endpoints": att["endpoints"], "receipts": att["receipts"]}


# ================================================================================================
# Comparison with the artefact
# ================================================================================================
def leaves(d: dict, prefix: str = ""):
    for k, v in d.items():
        p = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            yield from leaves(v, p)
        else:
            yield p, v


def lookup(doc: dict, path: str):
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return "<missing>"
        cur = cur[part]
    return cur


def agreement(counts: dict, artefact: dict) -> dict:
    table = [{"count": p, "rederived": v, "artefact": lookup(artefact, p), "equal": v == lookup(artefact, p)}
             for p, v in leaves(counts)]
    return {"compared": len(table), "equal": sum(r["equal"] for r in table),
            "differing": [r for r in table if not r["equal"]], "table": table}


# ================================================================================================
# Part 2: raw receipts from other providers
# ================================================================================================
def fetch_receipt(url: str, tx: str):
    """`eth_getTransactionReceipt` at `url`; None unless it returns the receipt of `tx`."""
    req = urllib.request.Request(url, data=json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [tx]}).encode(),
        headers={"content-type": "application/json", "user-agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            rec = json.loads(resp.read()).get("result")
    except Exception:                                   # noqa: BLE001 - counted as not served
        return None
    if not isinstance(rec, dict) or (rec.get("transactionHash") or "").lower() != tx:
        return None
    return rec


def decode_raw_receipt(rec: dict) -> dict:
    """from, to and the ERC-20 Transfer logs (three topics, 32 bytes of data) of a raw receipt."""
    transfers = []
    for lg in rec.get("logs") or []:
        topics = [str(t).lower() for t in (lg.get("topics") or [])]
        data = str(lg.get("data") or "").lower()
        if (len(topics) == 3 and topics[0] == TRANSFER_TOPIC and len(data) == 66
                and all(len(t) == 66 for t in topics)):
            transfers.append((int(lg["logIndex"], 16), str(lg["address"]).lower(),
                              "0x" + topics[1][26:], "0x" + topics[2][26:], data))
    to = rec.get("to")
    return {"from": str(rec.get("from") or "").lower(), "to": str(to).lower() if to else None,
            "transfers": sorted(transfers)}


def _norm_url(u: str) -> str:
    return u.strip().rstrip("/").lower()


PART2_SEED = 20261125


def select_part2(checks: list[dict], sample: int | None, seed: int = PART2_SEED) -> tuple[list, dict]:
    """Part 2's checks, restricted when `sample` is given (change of 2026-11-25): every check of a
    transaction holding a record of a forged link, plus `sample` other transactions drawn uniformly
    without replacement (fixed seed, from the sorted list), each with all its checks. Returns
    (checks, description). `sample` None returns all checks. Raises ValueError on a negative size."""
    import random
    txs = sorted({c["tx"] for c in checks})
    if sample is None:
        return checks, {"rule": "every transaction (part 2 as written)", "transactions": len(txs)}
    if not isinstance(sample, int) or isinstance(sample, bool) or sample < 0:
        raise ValueError(f"the part-2 sample must be a non-negative integer, got {sample!r}")
    forged = sorted({c["tx"] for c in checks if c["link_class"] == "forged"})
    forged_set = set(forged)
    rest = [t for t in txs if t not in forged_set]
    picked = set(random.Random(seed).sample(rest, min(sample, len(rest))))
    keep = forged_set | picked
    return [c for c in checks if c["tx"] in keep], {
        "rule": "every transaction holding a record of a forged link, plus a uniform sample "
                "without replacement of the other transactions (fixed seed)",
        "population_transactions": len(txs), "forged_link_transactions": len(forged),
        "other_transactions": len(rest), "sampled_other_transactions": len(picked),
        "sample_asked": sample, "seed": seed}


def part2(chain: str, checks: list[dict], receipts: dict, served_by: dict, fetch=fetch_receipt,
          pause: float = RAW_PACE, rounds: int = RAW_ROUNDS, endpoints: list[str] | None = None,
          log=print) -> dict:
    endpoints = endpoints if endpoints is not None else RAW_ENDPOINTS[chain]
    by_tx = defaultdict(list)
    for c in checks:
        by_tx[c["tx"]].append(c)
    tally = Counter()
    by_endpoint = Counter()
    for n, (tx, recs) in enumerate(sorted(by_tx.items())):
        cached_eps = {_norm_url(e) for e in served_by.get(tx, set())}
        others = [u for u in endpoints if _norm_url(u) not in cached_eps]
        got = None
        for _ in range(rounds):
            for url in others:
                rec = fetch(url, tx)
                time.sleep(pause)
                if rec is not None:
                    got = (url, rec)
                    break
            if got:
                break
        if got is None:
            tally["not_served"] += 1
            continue
        url, rec = got
        by_endpoint[url] += 1
        tally["served"] += 1
        raw, cached = decode_raw_receipt(rec), receipts[tx]
        same_from_to = raw["from"] == cached["from"] and raw["to"] == cached["to"]
        tally["from_to_equal"] += same_from_to
        tally["transfer_list_equal"] += raw["transfers"] == sorted(cached["transfers"])
        for c in recs:
            tally["records"] += 1
            present_raw = c["record"] in set(raw["transfers"])
            present_cache = c["record"] in set(cached["transfers"])
            tally["record_presence_equal"] += present_raw == present_cache
            k = record_kind(c["registry"], c["zero"], c["record"], c["record"][2], c["record"][1], raw)
            ok = same_from_to and present_raw == present_cache and k == c["kind"]
            tally["kind_equal"] += k == c["kind"]
            tally["records_confirmed"] += ok
            tally[f"confirmed_{c['link_class']}"] += ok
        if (n + 1) % 100 == 0:
            log(f"part 2: {n + 1:,} of {len(by_tx):,} transactions asked", flush=True)
    txs = len(by_tx)
    return {"transactions": txs, "records": tally["records"], "served": tally["served"],
            "not_served": tally["not_served"], "by_endpoint": dict(by_endpoint),
            "from_to_equal": tally["from_to_equal"],
            "transfer_list_equal_diagnostic": tally["transfer_list_equal"],
            "record_presence_equal": tally["record_presence_equal"],
            "kind_equal": tally["kind_equal"], "records_confirmed": tally["records_confirmed"],
            "confirmed_by_link_class": {k[len("confirmed_"):]: v for k, v in tally.items()
                                        if k.startswith("confirmed_")},
            "ok": tally["not_served"] == 0 and tally["served"] == txs
            and tally["from_to_equal"] == tally["served"]
            and tally["records_confirmed"] == tally["records"]}


# ================================================================================================
def parse_artefact_name(path: Path) -> tuple[str, int, int, bool]:
    m = re.fullmatch(r"airdrop_(?P<chain>[a-z0-9-]+)_w(?P<a>\d+)-(?P<b>\d+)(?P<pilot>_PILOT)?\.json",
                     Path(path).name)
    if not m:
        raise ValueError(f"{Path(path).name} is not named airdrop_<chain>_w<from>-<to>[_PILOT].json")
    return m.group("chain"), int(m.group("a")), int(m.group("b")), bool(m.group("pilot"))


def main(argv=None, fetch=fetch_receipt, pause: float = RAW_PACE) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--artefact", required=True, type=Path)
    ap.add_argument("--workers", type=int, default=MAX_WORKERS)
    ap.add_argument("--batch-rows", type=int, default=BATCH_ROWS)
    ap.add_argument("--resume", action="store_true", help="reuse finished chunk outputs in the scratch")
    ap.add_argument("--clean", action="store_true", help="remove the scratch after a successful run")
    ap.add_argument("--network", action="store_true", help="also run part 2")
    ap.add_argument("--min-free-gb", type=float, default=50.0)
    ap.add_argument("--corpus-dir", type=Path)
    ap.add_argument("--registry-config", type=Path)
    ap.add_argument("--fake-tokens", type=Path)
    ap.add_argument("--exchange-sql", type=Path)
    ap.add_argument("--kinds", type=Path)
    ap.add_argument("--receipts", type=Path)
    ap.add_argument("--detection", type=Path)
    ap.add_argument("--scratch-root", type=Path, default=SCRATCH_ROOT)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--part2-sample", type=int, default=None,
                    help="part 2 on the forged links' transactions plus N others (change of 2026-11-25)")
    ap.add_argument("--part2-seed", type=int, default=PART2_SEED)
    a = ap.parse_args(argv)
    if a.part2_sample is not None and not a.network:
        ap.error("--part2-sample needs --network")
    chain, w_first, w_end, pilot = parse_artefact_name(a.artefact)
    art = json.loads(a.artefact.read_text())
    first, end = (int(x) for x in (art.get("window") or {}).get("blocks", [w_first, w_end]))
    if (first, end) != (w_first, w_end):
        raise RuntimeError(f"window.blocks [{first}, {end}) differs from the file name")
    cfg = {"chain": chain, "first": first, "end": end, "pilot": pilot,
           "corpus_dir": a.corpus_dir or REPO / "data" / "raw" / "hypersync" / chain,
           "registry_config": a.registry_config,
           "fake_csv": a.fake_tokens or REPO / "results" / f"{chain}_fake_tokens.csv",
           "exchange_sql": a.exchange_sql or FE / "data" / "labels" / "dune-spellbook" / "cex_evms_addresses.sql",
           "kinds": a.kinds or FE / "data" / "account_status" / f"{chain}.json",
           "receipts": a.receipts or FE / "data" / "receipts_airdrop" / f"{chain}.jsonl",
           "detection": a.detection or REPO / "results" / f"{chain}_detection.json",
           "scratch": a.scratch_root / chain / "airdrop_rederive" / f"w{first}-{end}",
           "workers": a.workers, "batch_rows": a.batch_rows, "resume": a.resume,
           "min_free_gb": a.min_free_gb}
    mine = recount(cfg)
    agree = agreement(mine["counts"], art)
    out = {"what": "independent re-derivation of an E10 artefact (airdrop multi-participation); "
                   "see the script header",
           "artefact": {"file": a.artefact.name,
                        "generated_utc": (art.get("manifest") or {}).get("generated_utc")},
           "counts": mine["counts"], "diagnostics": mine["diagnostics"], "agreement": agree}
    bad = bool(agree["differing"])
    if a.network:
        checks, out["part2_selection"] = select_part2(mine["checks"], a.part2_sample, a.part2_seed)
        out["part2"] = part2(chain, checks, mine["receipts"], mine["endpoints"], fetch=fetch,
                             pause=pause)
        bad = bad or not out["part2"]["ok"]
    out["generated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    dest = a.out or HERE / f"rederive_airdrop_{chain}{'_pilot' if pilot else ''}.json"
    guard_drive(dest.parent)
    dest.write_text(json.dumps(out, indent=1) + "\n")
    print(f"agreement: {agree['equal']} of {agree['compared']} counts equal", flush=True)
    for r in agree["differing"]:
        print(f"  differs: {r['count']}: rederived {r['rederived']}, artefact {r['artefact']}", flush=True)
    if "part2" in out:
        p = out["part2"]
        print(f"part 2: {p['served']} of {p['transactions']} transactions served by another provider, "
              f"{p['records_confirmed']} of {p['records']} records confirmed", flush=True)
    if a.clean and not bad:
        shutil.rmtree(guard_drive(Path(cfg["scratch"])))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
