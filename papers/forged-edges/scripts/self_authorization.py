#!/usr/bin/env python3
"""Victor's self-authorization heuristic (FC 2020, Section 5.3) on several record sets.

Question
--------
Does the heuristic's output change when the approvals that the nominal owner need not have written
are removed? Deposit-address reuse, the paper's main heuristic, barely moved
(`deposit_reuse.py`). This is the second published heuristic, and it reads Approval events from
any emitter.

The method as published (Section 5.3; account terms from Section 4.1)
---------------------------------------------------------------------
"Out of these, 338,510 are between active EOA addresses. As there may still be exchange addresses
among the approved spenders, we remove them accordingly. Finally, we extract all unique pairs of
owners and spenders, disregarding the type of token or the amount. [...] a limit of up to 10
owners approving the same spender and up to 10 spenders approved by the same owner". An address
is inactive "If [it] was never source of a transaction".

As implemented here, in this order:
1. ERC-20-form Approval logs of the block window (32-byte data, two address topics).
2. Unique (owner, spender) pairs with owner != spender.
3. Keep pairs whose owner AND spender are active EOAs (`account_status.py`).
4. Remove pairs whose spender is a labelled exchange address.
5. Keep pairs whose owner has at most 10 spenders and whose spender has at most 10 owners, both
   counted once on the pair set that step 4 leaves.
6. Entities are the connected components of the remaining pairs.

Record classes (bits of `edge_provenance.py`, by emitter and value)
-------------------------------------------------------------------
A registry token, value > 0     Z registry token, value 0
C exact impersonator token      D decorated impersonator token
O any other token, value > 0    OZ any other token, value 0
An impersonator token can emit an Approval naming any owner and spender. A zero-value approval on
a genuine token is either a revocation written by the owner or a by-product of a zero-value
`transferFrom` by a stranger (tokens that emit Approval when an allowance is spent); the logs on
disk carry no transaction sender, so the two are not separated.

Arms
----
raw             every class (the heuristic as published)
moderate        A | O   (positive value, emitter not an impersonator)
strict          A       (registry tokens, positive value)
no_zero               raw without Z, OZ    (attribution)
no_counterfeit        raw without C, D     (attribution)
no_exact_counterfeit  raw without C        (lower bound, see below)

Readings, fixed before the first run on real data (2026-11-16)
--------------------------------------------------------------
Each comparison of two arms gets one reading:
  moves   >= 0.01 of kept pairs differ (symmetric difference / union), OR >= 0.01 of clustered
          addresses differ, OR >= 0.01 of entities differ (entities of either arm with no identical
          entity in the other, over all distinct entities)
  barely  all three < 0.001
  small   otherwise
Every statistic counts an object once, so one large entity cannot carry the reading; that was the
defect of the reading fixed for `deposit_reuse.py`. Addresses that change entity are reported and
are not part of the reading.
Two comparisons bound the answer, and the verdict needs both:
  upper bound  raw against moderate. It removes everything of a forgeable form, and with it
               genuine revocations (zero value, written by the owner) and the ordinary tokens that
               the loose "decorated" match catches. A pair whose approval predates the window and
               whose revocation falls inside it is also "zero value only", so a partial window
               inflates this bound.
  lower bound  raw against no_exact_counterfeit. It removes only approvals emitted by tokens that
               carry a registry symbol without being the registry token.
  Verdict: "moves" only if the LOWER bound reads moves. If only the upper bound reads moves, the
  result is "not attributed": it cannot be told from revocations without joining the approvals to
  the transfers of the same transaction, which this script does not do. Otherwise the verdict is
  the upper bound's reading.
Run of record: the run on the window on disk when the Approval pull stops (its deadline is
2026-11-19T16:33:59Z). Runs on earlier windows are pilots; they are named `_PILOT` and their
readings are not results.

Spot check of the pull (changed 2026-11-18, before the run of record; no rule or reading changed)
-------------------------------------------------------------------------------------------------
Since 2026-11-17 the corpus has two sources: HyperSync, and `eth_getLogs` on a public endpoint
(`fetch_approvals_rpc.py`, which marks each of its chunks with `_SOURCE.json`). The spot check
counts the Approval logs of a few block ranges on a public endpoint and compares with the disk.
It never asks the endpoint a chunk came from, and it asks the endpoint that audited the chunk at
pull time last, so that a match is evidence from another provider. An endpoint that refuses a
200-block range is asked in ten-block pieces, all of which must be answered. Before this change
the first endpoint of the list was asked for every range; that endpoint is the source of the
`eth_getLogs` chunks, so such a range would have been compared with itself and reported as an
independent check. A run of record must have at least one checked range among the chunks of each
source; a pilot need not.

Declared differences from the published method
----------------------------------------------
S1 Scope: one rollup and a recent block window, not Ethereum to 2019.
S2 ERC-721 approvals share the event signature; they arrive with empty data and are excluded.
S3 Account type and activity are the node's state at lookup time, not at the time of the event;
   EIP-7702 delegated accounts count as EOAs.
S4 The window is partial while the pull runs: the two degree limits see only the approvals inside
   the window, so an address with more partners over the full history can pass them here.
S5 Exchange labels come from the pinned public lists under `data/labels/`.
S6 The degree limits are applied in one pass; the paper does not say whether it iterates.
S7 Pairs with owner = spender cluster nothing; they are counted and set aside.

Inputs: `data/raw/hypersync_approvals/<chain>/chunk_*/logs.parquet` (completed chunks only, and
only the contiguous run that ends at the newest completed chunk), token sets from
`results/<chain>_fake_tokens.csv` and the registry, exchange labels, account kinds.
Outputs: `results/self_authorization_<chain>[_arbiscan]_w<from>-<to>[_PILOT].json`; with
`_VALIDATION_FAILED` appended if a check fails. Side effect: the account-status cache.
Failure modes (all loud): no completed chunk (FileNotFoundError); malformed address fields
(ValueError from `edge_provenance`); account coverage below `--min-coverage` (RuntimeError, no
artefact); unknown label source (ValueError).
Complexity: one pass over the logs, O(rows); memory O(distinct pairs) (41 bytes each).
Dependencies: numpy, pyarrow, scipy; `edge_provenance.py`, `dust_sweep.py`, `deposit_reuse.py`,
`account_status.py`. Network: public RPC for account kinds and the optional spot check.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import deposit_reuse as dr  # noqa: E402
import edge_provenance as ep  # noqa: E402

from src.dataio import ERC20_DATA_HEXLEN, ZERO_DATA  # noqa: E402

REPO = ep.REPO
APPROVAL_TOPIC0 = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
DEGREE_CAP = 10
ALL_CLASSES = ep.A | ep.Z | ep.C | ep.D | ep.O | ep.OZ
ARMS = {"raw": ALL_CLASSES, "moderate": ep.A | ep.O, "strict": ep.A,
        "no_zero": ALL_CLASSES & ~(ep.Z | ep.OZ), "no_counterfeit": ALL_CLASSES & ~(ep.C | ep.D),
        "no_exact_counterfeit": ALL_CLASSES & ~ep.C}
COMPARISONS = {"raw_vs_moderate": ("raw", "moderate"), "moderate_vs_strict": ("moderate", "strict"),
               "raw_vs_strict": ("raw", "strict"), "raw_vs_no_zero": ("raw", "no_zero"),
               "raw_vs_no_counterfeit": ("raw", "no_counterfeit"),
               "raw_vs_no_exact_counterfeit": ("raw", "no_exact_counterfeit")}
UPPER_BOUND, LOWER_BOUND = "raw_vs_moderate", "raw_vs_no_exact_counterfeit"
MOVES_SHARE, BARELY_SHARE = 0.01, 0.001
SCAN_COLUMNS = ["address", "data", "topic0", "topic1", "topic2", "block_number"]
# Rows classified at once. A string column of a Base chunk passes 2 GiB (32-bit offsets) above
# about 32.5 million rows of 66-character values, and combining it then fails ("offset
# overflow", 2026-12-01, twelve Base chunks of 32.4 to 50.5 million rows). Larger chunks are
# classified in slices of this size and merged as chunks are (counts summed, pairs de-duplicated
# with their class bits OR-ed), which gives the same result as one pass. 32,000,000 values of 66
# characters take 2.112e9 bytes, under the limit of 2,147,483,647. Every Arbitrum One chunk (at
# most 4.3 million rows) and every Optimism chunk (at most 19.1 million ERC-20-form rows, measured
# 2026-12-01) fits in one slice, so their path is unchanged.
SCAN_SLICE_ROWS = 32_000_000
KIND_CODE = {None: 0, acct.CONTRACT: 1, acct.EOA_ACTIVE: 2, acct.EOA_INACTIVE: 3}
UNRESOLVED, IS_CONTRACT, IS_ACTIVE, IS_INACTIVE = 0, 1, 2, 3
DEFAULT_MIN_COVERAGE = 0.999
SPOT_RANGES, SPOT_BLOCKS = 5, 200
SPOT_TILE_BLOCKS = 10                    # longest eth_getLogs range some public endpoints accept
SOURCE_FILE = "_SOURCE.json"             # written by fetch_approvals_rpc.py beside a chunk it placed
HYPERSYNC, GETLOGS = "hypersync", "eth_getLogs"
# Endpoints asked by the spot check after those of `token_meta.rpc_chain_for`. Measured on
# 2026-11-18: both refuse a 200-block range and answer ten-block ones for the whole history; the
# first was never used by the pull, the second audited the eth_getLogs chunks at pull time.
SPOT_EXTRA_ENDPOINTS = {"arbitrum-one": ["https://arbitrum.drpc.org",
                                         "https://arbitrum-one.public.blastapi.io"]}
# A chain listed here is checked against these endpoints only, in this order. Optimism, measured
# on 2026-11-18: the first answers a 200-block range in one query for blocks from 4 million to the
# newest; the second is the source of the eth_getLogs chunks and the third audited them at pull
# time. In seven chunks the first and third gave the count on disk for a 200-block range, and
# they agreed on five of six ranges of older blocks (the third did not answer for the sixth).
# The two fallbacks of `token_meta` for this chain refuse eth_getLogs for all but recent blocks.
# op-pokt.nodies.app must not be added: for six ranges of blocks 133 to 138 million it returned
# an empty list where the disk and both other endpoints hold 496 to 3,708 logs.
SPOT_ENDPOINTS = {"optimism": ["https://optimism.gateway.tenderly.co",
                               "https://mainnet.optimism.io", "https://optimism.drpc.org"],
                  # Base, 2026-12-01: drpc returned the 12 Approval logs on disk for blocks
                  # 10,000,000 to 10,000,009 and is neither the pull's source nor its audit
                  "base": ["https://base.drpc.org", "https://base.gateway.tenderly.co",
                           "https://base-mainnet.public.blastapi.io"],
                  # Ethereum (E18), 2026-12-10: each returned the 7,514 Approval logs on disk for
                  # blocks 26,530,000 to 26,530,199 and the 89 for blocks 3,804,000 to 3,804,199,
                  # field by field; eth-pokt.nodies.app refuses 200 blocks and audits the pull.
                  # flashbots is last: later the same day one of its answers for block 3,800,850
                  # was the error "pruned history unavailable ... earliest available 15500000"
                  # (code 4444) and the next answer for the same range was complete; an error
                  # moves the check to the next endpoint, it is never counted as zero
                  "eth": ["https://rpc.mevblocker.io", "https://mainnet.gateway.tenderly.co",
                          "https://rpc.flashbots.net"]}
DEFAULT_APPROVALS = REPO / "data" / "raw" / "hypersync_approvals"
READINGS = {
    "upper_bound": UPPER_BOUND, "lower_bound": LOWER_BOUND,
    "verdict": "moves only if the lower bound reads moves; 'not attributed' if only the upper "
               "bound does; otherwise the upper bound's reading",
    "moves": f">= {MOVES_SHARE} of kept pairs differ (symmetric difference / union) OR "
             f">= {MOVES_SHARE} of clustered addresses differ OR >= {MOVES_SHARE} of entities "
             "differ (entities of either arm with no identical entity in the other / all distinct "
             "entities)",
    "barely": f"all three < {BARELY_SHARE}",
    "small": "otherwise",
    "fixed": "2026-11-16, before the first run on real data",
    "run_of_record": "the window on disk when the Approval pull stops; earlier runs are pilots",
    "attribution_note": "comparisons that remove zero-value approvals also remove genuine "
                        "revocations, and a partial window inflates them",
}
DEVIATIONS = {
    "S1": "one rollup and a recent block window, not Ethereum to 2019",
    "S2": "ERC-721 approvals (empty data) excluded",
    "S3": "account type and activity from the node at lookup time; EIP-7702 accounts are EOAs",
    "S4": "partial window: the degree limits see only approvals inside the window",
    "S5": "exchange labels from pinned public lists",
    "S6": "degree limits applied in one pass",
    "S7": "pairs with owner = spender counted and set aside",
}


# ================================================================================================
# Window
# ================================================================================================
def chunk_bounds(name: str) -> tuple[int, int]:
    """(first block, end block) from a chunk directory name `chunk_<from>_<to>`."""
    _, lo, hi = name.split("_")
    return int(lo), int(hi)


def recent_window(chain_dir: Path, limit_chunks: int | None = None) -> dict:
    """The completed chunks that form one block interval ending at the newest completed block.

    A chunk counts as completed when it has `_DONE`; `_DONE` without `logs.parquet` is a chunk
    with no Approval log. Raises FileNotFoundError when no chunk is completed.
    """
    done = sorted((*chunk_bounds(c.name), c) for c in Path(chain_dir).glob("chunk_*")
                  if c.is_dir() and (c / "_DONE").exists())
    if not done:
        raise FileNotFoundError(f"no completed Approval chunk under {chain_dir}")
    run = [done[-1]]
    for item in reversed(done[:-1]):
        if item[1] != run[0][0]:
            break
        run.insert(0, item)
    if limit_chunks:
        run = run[-limit_chunks:]
    return {"chunks": run, "window": [run[0][0], run[-1][1]], "chunks_used": len(run),
            "chunks_completed_on_disk": len(done),
            "corpus_complete": (Path(chain_dir) / "_CHAIN_DONE").exists()}


# ================================================================================================
# Scan
# ================================================================================================
_G: dict = {}


def _init(registry, exact, decorated):
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)
    _G["sets"] = tuple(pa.array(x, type=pa.string()) for x in (registry, exact, decorated))


def _empty_scan() -> dict:
    return {"rows": 0, "rows_parquet_metadata": 0, "wrong_topic0": 0, "outside_block_range": 0,
            "erc20_form": 0, "other_form": 0, "dirty_topics": 0, "self_rows": 0,
            "class_rows": np.zeros(ep.N_MASKS, dtype=np.int64),
            "keys": np.zeros((0, 40), np.uint8), "masks": np.zeros(0, np.uint8),
            "self_keys": np.zeros((0, 20), np.uint8), "self_masks": np.zeros(0, np.uint8)}


def scan_chunk(args) -> dict:
    """Classify one chunk's Approval logs and return its distinct (owner, spender) pairs with the
    OR of their class bits. args = (path of logs.parquet, first block, end block). Pure apart from
    reading the file. Raises on malformed address fields."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    lp, lo, hi = args
    registry, exact, decorated = _G["sets"]
    st = _empty_scan()
    st["rows_parquet_metadata"] = pq.ParquetFile(lp).metadata.num_rows
    t = pq.read_table(lp, columns=SCAN_COLUMNS)
    n = t.num_rows
    st["rows"] = n
    if n == 0:
        return st
    st["wrong_topic0"] = n - (pc.sum(pc.equal(pc.utf8_lower(t["topic0"]), APPROVAL_TOPIC0)).as_py()
                              or 0)
    bn = t["block_number"]
    st["outside_block_range"] = pc.sum(pc.or_(pc.less(bn, pa.scalar(lo, pa.uint64())),
                                              pc.greater_equal(bn, pa.scalar(hi, pa.uint64())))
                                       ).as_py() or 0
    erc20 = pc.and_(pc.equal(pc.utf8_length(t["data"]), ERC20_DATA_HEXLEN),
                    pc.and_(pc.is_valid(t["topic1"]), pc.is_valid(t["topic2"])))
    sub = t.filter(erc20).combine_chunks()
    m = sub.num_rows
    st["erc20_form"], st["other_form"] = m, n - m
    if m == 0:
        return st
    if m <= SCAN_SLICE_ROWS:
        st.update(_classify_rows(sub, registry, exact, decorated))
        return st
    parts = [_classify_rows(sub.slice(i, SCAN_SLICE_ROWS), registry, exact, decorated)
             for i in range(0, m, SCAN_SLICE_ROWS)]
    for key in ("dirty_topics", "self_rows"):
        st[key] = int(sum(p[key] for p in parts))
    st["class_rows"] = sum((p["class_rows"] for p in parts), np.zeros(ep.N_MASKS, np.int64))
    for k, msk in (("keys", "masks"), ("self_keys", "self_masks")):
        uk, um = ep.dedupe(np.concatenate([p[k] for p in parts]),
                           np.concatenate([p[msk] for p in parts]))
        st[k], st[msk] = uk.copy(), um.copy()
    return st


def _classify_rows(sub, registry, exact, decorated) -> dict:
    """Class bits, pairs and counts of ERC-20-form Approval rows (a pyarrow Table of at most
    SCAN_SLICE_ROWS rows, so that no string column passes the 2 GiB of 32-bit offsets when it is
    combined). Returns dirty_topics, self_rows, class_rows, keys/masks and self_keys/self_masks,
    the pairs de-duplicated within the rows given. Raises on malformed address fields."""
    import pyarrow as pa
    import pyarrow.compute as pc

    def col(name):
        c = sub.column(name)
        return c.combine_chunks() if isinstance(c, pa.ChunkedArray) else c
    ep.fixed_width_matrix(col("address"), ep.ADDRESS_HEXLEN)             # width check only
    addr = pc.utf8_lower(col("address"))
    mask = ep.class_masks(
        pc.is_in(addr, value_set=registry).to_numpy(zero_copy_only=False),
        pc.is_in(addr, value_set=exact).to_numpy(zero_copy_only=False),
        pc.is_in(addr, value_set=decorated).to_numpy(zero_copy_only=False),
        pc.equal(col("data"), ZERO_DATA).to_numpy(zero_copy_only=False))
    owner, d1 = ep.topic_addresses(col("topic1"))
    spender, d2 = ep.topic_addresses(col("topic2"))
    out = {"dirty_topics": d1 + d2,
           "class_rows": np.bincount(mask, minlength=ep.N_MASKS).astype(np.int64)}
    selfp = (owner == spender).all(axis=1)
    out["self_rows"] = int(selfp.sum())
    sk, sm = ep.dedupe(np.ascontiguousarray(owner[selfp]), mask[selfp])
    uk, um = ep.dedupe(np.concatenate([owner[~selfp], spender[~selfp]], axis=1), mask[~selfp])
    out["self_keys"], out["self_masks"] = sk.copy(), sm.copy()
    out["keys"], out["masks"] = uk.copy(), um.copy()
    return out


def merge_scans(parts: list[dict]) -> dict:
    """Sum the counts of the per-chunk scans and de-duplicate their pairs across chunks."""
    out = _empty_scan()
    for key in ("rows", "rows_parquet_metadata", "wrong_topic0", "outside_block_range",
                "erc20_form", "other_form", "dirty_topics", "self_rows"):
        out[key] = int(sum(p[key] for p in parts))
    out["class_rows"] = sum((p["class_rows"] for p in parts), np.zeros(ep.N_MASKS, np.int64))
    if parts:
        k, m = ep.dedupe(np.concatenate([p["keys"] for p in parts]),
                         np.concatenate([p["masks"] for p in parts]))
        out["keys"], out["masks"] = k.copy(), m.copy()
        k, m = ep.dedupe(np.concatenate([p["self_keys"] for p in parts]),
                         np.concatenate([p["self_masks"] for p in parts]))
        out["self_keys"], out["self_masks"] = k.copy(), m.copy()
    return out


# ================================================================================================
# Pure helpers
# ================================================================================================
def hex_addresses(mat: np.ndarray) -> list[str]:
    """(n, 20) uint8 -> lower-case 0x strings, in row order."""
    raw = np.ascontiguousarray(mat).tobytes()
    return ["0x" + raw[i:i + 20].hex() for i in range(0, len(raw), 20)]


def kind_codes(mat: np.ndarray, status_fn) -> tuple[np.ndarray, dict]:
    """Account kind code per row of an (n, 20) address matrix, plus the lookup's own counts.
    `status_fn(list of 0x addresses) -> ({address: kind or None}, stats)`. A missing address
    raises KeyError: the lookup must answer for every address it was given."""
    hexes = hex_addresses(mat)
    status, stats = status_fn(hexes) if hexes else ({}, {"requested": 0})
    codes = np.fromiter((KIND_CODE[status[h]] for h in hexes), dtype=np.uint8, count=len(hexes))
    return codes, stats


def kind_counts(codes: np.ndarray) -> dict:
    c = np.bincount(codes, minlength=4)
    return {"addresses": int(len(codes)), "unresolved": int(c[UNRESOLVED]),
            "contract": int(c[IS_CONTRACT]), "eoa_active": int(c[IS_ACTIVE]),
            "eoa_inactive": int(c[IS_INACTIVE]),
            "coverage": 1.0 if len(codes) == 0 else float(1 - c[UNRESOLVED] / len(codes))}


def form_breakdown(masks: np.ndarray) -> dict:
    """How many pairs rest on which form of record. A pair with any A or O record has an approval
    of positive value from a token that is not an impersonator; the others exist only through
    forms the nominal owner need not have written."""
    pos = (masks & (ep.A | ep.O)) != 0
    zero = (masks & (ep.Z | ep.OZ)) != 0
    imp = (masks & (ep.C | ep.D)) != 0
    return {"pairs": int(len(masks)), "with_positive_non_impersonator_record": int(pos.sum()),
            "zero_value_only": int((~pos & zero & ~imp).sum()),
            "impersonator_token_only": int((~pos & imp & ~zero).sum()),
            "zero_value_and_impersonator_only": int((~pos & zero & imp).sum()),
            "registry_positive_record": int(((masks & ep.A) != 0).sum())}


def heuristic(owners: np.ndarray, spenders: np.ndarray, n_nodes: int,
              cap: int = DEGREE_CAP) -> dict:
    """Steps 5 and 6 on integer node ids.

    owners, spenders: ids of the unique pairs between active EOAs with exchange spenders removed.
    Returns the kept pairs, a per-node entity label (-1 for an address in no kept pair), the
    membership mask, entity sizes indexed by label, and summary counts. O(pairs + nodes).
    """
    from scipy.sparse import coo_matrix
    from scipy.sparse.csgraph import connected_components

    owners, spenders = np.asarray(owners, np.int64), np.asarray(spenders, np.int64)
    outdeg = np.bincount(owners, minlength=n_nodes)
    indeg = np.bincount(spenders, minlength=n_nodes)
    keep = (outdeg[owners] <= cap) & (indeg[spenders] <= cap)
    ko, ks = owners[keep], spenders[keep]
    member = np.zeros(n_nodes, dtype=bool)
    member[ko] = True
    member[ks] = True
    labels = np.full(n_nodes, -1, dtype=np.int64)
    sizes = np.zeros(0, dtype=np.int64)
    if len(ko):
        g = coo_matrix((np.ones(len(ko), np.int8), (ko, ks)), shape=(n_nodes, n_nodes))
        _, lab = connected_components(g, directed=False)
        labels[member] = lab[member]
        sizes = np.bincount(labels[member], minlength=int(lab.max()) + 1)
    real = sizes[sizes > 0]
    return {"ko": ko, "ks": ks, "labels": labels, "member": member, "sizes": sizes,
            "summary": {"pairs_between_active_eoas": int(len(owners)),
                        "owners_over_limit": int((outdeg > cap).sum()),
                        "spenders_over_limit": int((indeg > cap).sum()),
                        "pairs_dropped_by_limit": int((~keep).sum()),
                        "pairs_kept": int(keep.sum()), "addresses": int(member.sum()),
                        "entities": int(len(real)),
                        "entities_of_two": int((real == 2).sum()),
                        "entities_of_three_to_ten": int(((real >= 3) & (real <= 10)).sum()),
                        "entities_over_ten": int((real > 10).sum()),
                        "largest_entity": int(real.max()) if len(real) else 0}}


def identical_entities(la: np.ndarray, sa: np.ndarray, lb: np.ndarray, sb: np.ndarray) -> int:
    """Number of entities of arm a that are, as sets of addresses, also entities of arm b.
    la, lb: per-node labels (-1 = not clustered); sa, sb: entity sizes indexed by label. An entity
    of a is identical to one of b iff all its members carry one b label and the two sizes agree."""
    m = la >= 0
    if not m.any():
        return 0
    pairs = np.unique(np.stack([la[m], lb[m]], axis=1), axis=0)
    ua, first, n_b = np.unique(pairs[:, 0], return_index=True, return_counts=True)
    single = n_b == 1
    ea, eb = ua[single], pairs[first[single], 1]
    ok = eb >= 0
    return int(np.count_nonzero(sa[ea[ok]] == sb[eb[ok]]))


def partition_change(la: np.ndarray, lb: np.ndarray) -> tuple[int, int, int]:
    """(addresses that change entity, a-entities meeting several b-entities, b-entities meeting
    several a-entities) for addresses clustered in both arms. Same definition as the nested
    function in `deposit_reuse.compare`; independent of how entities are numbered."""
    if len(la) == 0:
        return 0, 0, 0
    pairs = np.unique(np.stack([la, lb], axis=1), axis=0)
    ua, na = np.unique(pairs[:, 0], return_counts=True)
    ub, nb = np.unique(pairs[:, 1], return_counts=True)
    moved = (na[np.searchsorted(ua, la)] > 1) | (nb[np.searchsorted(ub, lb)] > 1)
    return int(moved.sum()), int((na > 1).sum()), int((nb > 1).sum())


def _share(num, den):
    return None if den == 0 else float(num) / float(den)


def reading(shares: list) -> str:
    """The pre-fixed reading from the three shares (pairs, addresses, entities)."""
    if any(s is None for s in shares):
        return "undefined (empty denominator)"
    if any(s >= MOVES_SHARE for s in shares):
        return "moves"
    if all(s < BARELY_SHARE for s in shares):
        return "barely"
    return "small"


def verdict(upper: str, lower: str) -> str:
    """The pre-fixed verdict from the readings of the two bounding comparisons."""
    if lower == "moves":
        return "moves"
    if upper == "moves":
        return "not attributed (upper bound moves, lower bound does not)"
    return upper


def compare(a: dict, b: dict, n_nodes: int) -> dict:
    """Arm a against arm b on one node numbering (outputs of `heuristic`)."""
    ca = a["ko"] * np.int64(n_nodes) + a["ks"]
    cb = b["ko"] * np.int64(n_nodes) + b["ks"]
    both_pairs = int(np.intersect1d(ca, cb, assume_unique=True).size)
    only_a, only_b = int(len(ca)) - both_pairs, int(len(cb)) - both_pairs
    ma, mb = a["member"], b["member"]
    addr_a, addr_b, addr_both = int((ma & ~mb).sum()), int((mb & ~ma).sum()), int((ma & mb).sum())
    ident = identical_entities(a["labels"], a["sizes"], b["labels"], b["sizes"])
    ea, eb = a["summary"]["entities"], b["summary"]["entities"]
    common = np.flatnonzero(ma & mb)
    changed, merged, split = partition_change(a["labels"][common], b["labels"][common])
    out = {
        "pairs_only_in_first": only_a, "pairs_only_in_second": only_b, "pairs_in_both": both_pairs,
        "pairs_differing_share": _share(only_a + only_b, only_a + only_b + both_pairs),
        "addresses_only_in_first": addr_a, "addresses_only_in_second": addr_b,
        "addresses_in_both": addr_both,
        "addresses_differing_share": _share(addr_a + addr_b, addr_a + addr_b + addr_both),
        "entities_first": ea, "entities_second": eb, "entities_identical": ident,
        "entities_differing_share": _share(ea + eb - 2 * ident, ea + eb - ident),
        "common_addresses_changing_entity": changed,
        "common_addresses_changing_entity_share": _share(changed, len(common)),
        "first_entities_joining_several_second_entities": merged,
        "second_entities_joining_several_first_entities": split,
    }
    out["reading"] = reading([out["pairs_differing_share"], out["addresses_differing_share"],
                              out["entities_differing_share"]])
    return out


# ================================================================================================
# Independent spot check of the pull
# ================================================================================================
def spot_ranges(chunks: list, n: int = SPOT_RANGES, width: int = SPOT_BLOCKS) -> list[tuple]:
    """Up to n block ranges of `width` blocks, one from the middle of evenly spaced chunks.
    Deterministic. Returns (first block, end block, chunk directory)."""
    if not chunks or n <= 0:
        return []
    idx = sorted({int((i + 0.5) * len(chunks) / n) for i in range(n)})
    out = []
    for i in idx:
        lo, hi, c = chunks[i]
        start = lo + (hi - lo) // 2
        out.append((start, min(start + width, hi), c))
    return out


def local_count(chunk_dir: Path, start: int, end: int) -> int:
    """Approval logs of every form on disk for blocks [start, end)."""
    import pyarrow.parquet as pq
    lp = Path(chunk_dir) / "logs.parquet"
    if not lp.exists():
        return 0
    bn = pq.read_table(lp, columns=["block_number"]).column("block_number").to_numpy()
    return int(np.count_nonzero((bn >= start) & (bn < end)))


def chunk_source(chunk_dir: Path) -> dict:
    """Where the logs of a chunk came from: {"source", "endpoint", "audit_endpoint"}.

    A chunk without `_SOURCE.json` is HyperSync's (`fetch_approvals.py` writes no marker; both
    endpoints are None). `fetch_approvals_rpc.py` writes the marker with the endpoint it pulled
    from and the endpoint that audited the chunk. Raises ValueError when a marker cannot be read
    or names no source or no endpoint: a chunk of unknown origin must not pass for HyperSync's.
    """
    marker = Path(chunk_dir) / SOURCE_FILE
    if not marker.exists():
        return {"source": HYPERSYNC, "endpoint": None, "audit_endpoint": None}
    try:
        d = json.loads(marker.read_text())
        source, endpoint = d["source"], d["endpoint"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"{marker}: source marker cannot be read ({exc!r})") from exc
    if not (isinstance(source, str) and source and isinstance(endpoint, str) and endpoint):
        raise ValueError(f"{marker}: source marker names no source or no endpoint")
    return {"source": source, "endpoint": endpoint, "audit_endpoint": d.get("audit_endpoint")}


def chunk_sources(chunks: list) -> dict:
    """Number of chunks of the window per source. chunks: (first block, end block, directory)."""
    out = {HYPERSYNC: 0, GETLOGS: 0}
    for _, _, c in chunks:
        source = chunk_source(c)["source"]
        out[source] = out.get(source, 0) + 1
    return out


def _ask_count(start: int, end: int, url: str, call) -> int | None:
    """Logs with the Approval topic in blocks [start, end) on one endpoint, in one query; None
    when the endpoint does not return a list."""
    query = {"fromBlock": hex(start), "toBlock": hex(end - 1), "topics": [APPROVAL_TOPIC0]}
    resp = call([{"jsonrpc": "2.0", "id": "g", "method": "eth_getLogs", "params": [query]}], url)
    r = resp[0] if resp else None
    if isinstance(r, dict) and isinstance(r.get("result"), list):
        return len(r["result"])
    return None


def remote_count(start: int, end: int, endpoints: list[str], call,
                 tile: int = SPOT_TILE_BLOCKS) -> tuple[int | None, str | None]:
    """Number of logs with the Approval topic in blocks [start, end) from the first endpoint that
    answers for the whole range; (None, None) when none does. `call(calls, url) -> list` as
    `_rpc_batch`. An endpoint that refuses the range in one query is asked for consecutive pieces
    of `tile` blocks; one refused piece and the endpoint is left (a partial count is never
    returned). `tile` <= 0 switches the pieces off."""
    for url in endpoints:
        n = _ask_count(start, end, url, call)
        if n is None and 0 < tile < end - start:
            n = 0
            for lo in range(start, end, tile):
                part = _ask_count(lo, min(lo + tile, end), url, call)
                if part is None:
                    n = None
                    break
                n += part
        if n is not None:
            return n, url
    return None, None


def spot_endpoints(chain: str, defaults: list[str]) -> list[str]:
    """Endpoints of the spot check for a chain, without repeats: the chain's own list in
    SPOT_ENDPOINTS, or `defaults` (the endpoints of `token_meta`) followed by
    SPOT_EXTRA_ENDPOINTS."""
    if chain in SPOT_ENDPOINTS:
        return list(dict.fromkeys(SPOT_ENDPOINTS[chain]))
    return list(dict.fromkeys(list(defaults) + SPOT_EXTRA_ENDPOINTS.get(chain, [])))


def spot_check(chunks: list, endpoints: list[str], call, n: int = SPOT_RANGES,
               width: int = SPOT_BLOCKS) -> dict:
    """Compare the number of Approval logs on disk with `eth_getLogs` on a public endpoint for a
    few block ranges.

    The endpoint a chunk came from is never asked about that chunk, and the endpoint that audited
    it at pull time is asked last, so every match is a count from another provider. A range no
    other endpoint serves is recorded as unavailable, not as a match. `checked_by_chunk_source`
    says how many checked ranges fell in the chunks of each source. Raises as `chunk_source`.
    """
    rows = []
    for start, end, c in spot_ranges(chunks, n, width):
        src = chunk_source(c)
        others = sorted((u for u in endpoints if u != src["endpoint"]),
                        key=lambda u: u == src["audit_endpoint"])           # stable: audit one last
        remote, url = remote_count(start, end, others, call)
        local = local_count(c, start, end)
        rows.append({"from_block": start, "to_block": end, "chunk_source": src["source"],
                     "source_endpoint": src["endpoint"], "on_disk": local, "endpoint": remote,
                     "endpoint_url": url, "match": None if remote is None else remote == local})
    checked = [r for r in rows if r["match"] is not None]
    by_source = {s: sum(1 for r in checked if r["chunk_source"] == s)
                 for s in sorted({r["chunk_source"] for r in rows})}
    return {"ranges": rows, "checked": len(checked), "checked_by_chunk_source": by_source,
            "mismatches": sum(1 for r in checked if not r["match"]),
            "note": "the endpoint a chunk came from is never asked about it; an unavailable range "
                    "is not evidence either way"}


# ================================================================================================
# Run
# ================================================================================================
def manifest(chain_dir: Path) -> dict:
    try:
        head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
    except Exception as exc:                      # recorded, not hidden
        head = f"unavailable: {exc}"
    scripts = ["self_authorization.py", "account_status.py", "fetch_approvals.py",
               "fetch_approvals_rpc.py", "fetch_approvals_aws.py", "edge_provenance.py",
               "deposit_reuse.py"]
    return {"scripts_sha256": {s: hashlib.sha256((HERE / s).read_bytes()).hexdigest()
                               for s in scripts},
            "git_head": head, "git_note": "the scripts are untracked at the time of the run",
            "chain_dir": str(chain_dir),
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python": sys.version.split()[0], "numpy": np.__version__}


def scan_window(chain: str, chain_dir: Path, results_dir: Path,
                workers: int = ep.DEFAULT_WORKERS, limit_chunks: int | None = None
                ) -> tuple[dict, list, dict]:
    """Steps 1 and 2: the window on disk, its scan jobs and the merged scan of its Approval logs.

    Returns (window as `recent_window` gives it, jobs = (path of logs.parquet, first block, end
    block) per chunk that has logs, merged scan). Raises as `recent_window` and `scan_chunk` do.
    """
    win = recent_window(chain_dir, limit_chunks)
    registry, exact, decorated = ep.load_token_sets(chain, results_dir)
    jobs = [(str(c / "logs.parquet"), lo, hi) for lo, hi, c in win["chunks"]
            if (c / "logs.parquet").exists()]
    if workers > 1 and len(jobs) > 1:
        with ProcessPoolExecutor(max_workers=min(workers, len(jobs)), initializer=_init,
                                 initargs=(registry, exact, decorated)) as pool:
            parts = list(pool.map(scan_chunk, jobs))
    else:
        _init(registry, exact, decorated)
        parts = [scan_chunk(j) for j in jobs]
    return win, jobs, merge_scans(parts)


def candidates(chain: str, keys: np.ndarray, masks: np.ndarray, status_fn, exch: np.ndarray,
               min_coverage: float = DEFAULT_MIN_COVERAGE) -> dict:
    """Steps 3 and 4: the pairs between two active EOAs whose spender is not a labelled exchange.

    keys: (n, 40) uint8 owner + spender of the distinct pairs; masks: their class bits; exch:
    (k, 20) exchange addresses. Account kinds are asked for every spender, then for the owners of
    the pairs with an active-EOA spender. Returns the candidate pairs (`keys`, `masks`), their
    node ids on one numbering (`o_ids`, `s_ids`, `nodes`, `n_nodes`) and the intermediate masks
    and counts that the funnel reports. Raises RuntimeError when the coverage of either lookup is
    below `min_coverage`. Shared with `approval_attribution.py`, so both scripts cluster the same
    pairs.
    """
    spenders, sp_inv = dr.unique_rows(keys[:, 20:], return_inverse=True)
    sp_codes, sp_stats = kind_codes(spenders, status_fn)
    pair_sp = sp_codes[sp_inv] if len(keys) else np.zeros(0, np.uint8)
    sp_active = pair_sp == IS_ACTIVE
    owners, ow_inv = dr.unique_rows(keys[sp_active][:, :20], return_inverse=True)
    ow_codes, ow_stats = kind_codes(owners, status_fn)
    pair_ow = ow_codes[ow_inv] if len(owners) else np.zeros(0, np.uint8)
    sp_kinds, ow_kinds = kind_counts(sp_codes), kind_counts(ow_codes)
    for name, kc in (("spenders", sp_kinds), ("owners", ow_kinds)):
        if kc["coverage"] < min_coverage:
            raise RuntimeError(
                f"{chain}: account kind unresolved for {kc['unresolved']:,} of "
                f"{kc['addresses']:,} {name} (coverage {kc['coverage']:.4f} < {min_coverage}); "
                f"refusing to cluster on a partial lookup. Re-run: resolved kinds are cached.")

    both = np.zeros(len(keys), dtype=bool)
    both[np.flatnonzero(sp_active)[pair_ow == IS_ACTIVE]] = True
    cand_k, cand_m = keys[both], masks[both]
    is_exch = dr.rows_in(cand_k[:, 20:], exch)
    cand_k, cand_m = cand_k[~is_exch], cand_m[~is_exch]
    m = len(cand_k)
    nodes, inv = dr.unique_rows(np.concatenate([cand_k[:, :20], cand_k[:, 20:]]),
                                return_inverse=True) if m else (np.zeros((0, 20), np.uint8),
                                                                np.zeros(0, np.int64))
    return {"keys": cand_k, "masks": cand_m, "o_ids": inv[:m], "s_ids": inv[m:], "nodes": nodes,
            "n_nodes": int(len(nodes)), "sp_active": sp_active, "pair_sp": pair_sp,
            "pair_ow": pair_ow, "both": both, "is_exch": is_exch, "sp_kinds": sp_kinds,
            "ow_kinds": ow_kinds, "sp_stats": sp_stats, "ow_stats": ow_stats}


def run(chain: str, chain_dir: Path, results_dir: Path, status_fn, labels: str = "dune",
        workers: int = ep.DEFAULT_WORKERS, limit_chunks: int | None = None,
        min_coverage: float = DEFAULT_MIN_COVERAGE, labels_dir: Path = dr.LABELS_DIR,
        spot=None, log=print) -> dict:
    """Scan, classify accounts, apply the heuristic to every arm and compare the arms.

    `status_fn(addresses) -> ({address: kind or None}, stats)` supplies account kinds (injectable:
    the tests pass a table, `main` passes `account_status.resolve`). `spot` is None or a function
    `(chunks) -> dict` for the independent spot check. Raises RuntimeError when account coverage
    is below `min_coverage`; nothing is written by this function.
    """
    t0 = time.time()
    exch, label_prov = dr.load_exchange_addresses(chain, labels, labels_dir)
    win, jobs, scan = scan_window(chain, chain_dir, results_dir, workers, limit_chunks)
    empty_chunks = win["chunks_used"] - len(jobs)
    keys, masks = scan["keys"], scan["masks"]
    log(f"{chain}: scanned {scan['rows']:,} rows in {len(jobs)} chunks, "
        f"{len(keys):,} distinct pairs, {time.time() - t0:.0f}s")

    cand = candidates(chain, keys, masks, status_fn, exch, min_coverage)
    sp_active, pair_sp, pair_ow = cand["sp_active"], cand["pair_sp"], cand["pair_ow"]
    both, is_exch = cand["both"], cand["is_exch"]
    sp_kinds, ow_kinds = cand["sp_kinds"], cand["ow_kinds"]
    sp_stats, ow_stats = cand["sp_stats"], cand["ow_stats"]
    cand_m, o_ids, s_ids, n_nodes = cand["masks"], cand["o_ids"], cand["s_ids"], cand["n_nodes"]
    m = len(cand_m)

    arms = {}
    for name, bits in ARMS.items():
        sel = (cand_m & bits) != 0
        arms[name] = heuristic(o_ids[sel], s_ids[sel], n_nodes)
    comparisons = {name: compare(arms[x], arms[y], n_nodes) for name, (x, y) in COMPARISONS.items()}

    ow_c = np.bincount(pair_ow, minlength=4)
    sp_c = np.bincount(pair_sp, minlength=4)
    result = {
        "chain": chain,
        "method": "Victor, FC 2020, Section 5.3 (self-authorization)",
        "readings": READINGS, "deviations": DEVIATIONS,
        "degree_limit": DEGREE_CAP,
        "window": {"blocks": win["window"], "chunks_used": win["chunks_used"],
                   "chunks_without_logs": empty_chunks,
                   "chunks_completed_on_disk": win["chunks_completed_on_disk"],
                   "corpus_complete": win["corpus_complete"],
                   "limited_to_chunks": limit_chunks,
                   "chunks_by_source": chunk_sources(win["chunks"])},
        "scan": {k: scan[k] for k in ("rows", "rows_parquet_metadata", "wrong_topic0",
                                      "outside_block_range", "erc20_form", "other_form",
                                      "dirty_topics", "self_rows")}
        | {"class_rows": {ep.BIT_NAMES[b]: int(scan["class_rows"][b]) for b in ep.BIT_NAMES},
           "class_rows_total": int(scan["class_rows"].sum()),
           "distinct_pairs": int(len(keys)),
           "pair_mask_histogram": np.bincount(masks, minlength=ep.N_MASKS).tolist(),
           "self_approving_addresses": int(len(scan["self_keys"]))},
        "accounts": {"spenders": sp_kinds, "owners_of_pairs_with_active_eoa_spender": ow_kinds,
                     "lookup_spenders": sp_stats, "lookup_owners": ow_stats,
                     "min_coverage": min_coverage},
        "labels": label_prov,
        "token_sets": {"registry_file": str(ep.registry_config(chain) or "analysis/config/tokens.json"),
                       "impersonators": ep.impersonator_list(chain)},
        "funnel": {
            "pairs": int(len(keys)),
            "spender_contract": int(sp_c[IS_CONTRACT]),
            "spender_inactive_eoa": int(sp_c[IS_INACTIVE]),
            "spender_unresolved": int(sp_c[UNRESOLVED]),
            "spender_active_eoa": int(sp_c[IS_ACTIVE]),
            "then_owner_contract": int(ow_c[IS_CONTRACT]),
            "then_owner_inactive_eoa": int(ow_c[IS_INACTIVE]),
            "then_owner_unresolved": int(ow_c[UNRESOLVED]),
            "both_active_eoa": int(both.sum()),
            "exchange_spender_removed": int(is_exch.sum()),
            "candidate_pairs": int(m), "candidate_addresses": n_nodes},
        "forms": {"all_pairs": form_breakdown(masks),
                  "pairs_with_active_eoa_spender": form_breakdown(masks[sp_active]),
                  "candidate_pairs": form_breakdown(cand_m)},
        "arms": {name: a["summary"] for name, a in arms.items()},
        "comparisons": comparisons,
        "reading_upper_bound": comparisons[UPPER_BOUND]["reading"],
        "reading_lower_bound": comparisons[LOWER_BOUND]["reading"],
        "verdict": verdict(comparisons[UPPER_BOUND]["reading"], comparisons[LOWER_BOUND]["reading"]),
        "spot_check": spot(win["chunks"]) if spot else {"ranges": [], "checked": 0,
                                                        "mismatches": 0, "note": "not run"},
        "seconds": round(time.time() - t0, 1),
    }
    return result


def validate(result: dict, of_record: bool = False) -> dict:
    """Internal consistency of a result. No published count of Approval logs exists to match, so
    the outside evidence is the spot check, which is reported separately. A run of record
    (`of_record`) must also have a checked spot range among the chunks of every source of its
    window; for a pilot that check is not required and reads true."""
    s, f, arms = result["scan"], result["funnel"], result["arms"]
    n = {a: arms[a]["pairs_between_active_eoas"] for a in arms}
    spot = result["spot_check"]
    reached = spot.get("checked_by_chunk_source", {})
    sources = [src for src, k in result["window"].get("chunks_by_source", {}).items() if k > 0]
    every_source = bool(sources) and all(reached.get(src, 0) > 0 for src in sources)
    checks = {
        "rows_match_parquet_metadata": s["rows"] == s["rows_parquet_metadata"],
        "every_row_has_the_approval_topic": s["wrong_topic0"] == 0,
        "every_row_inside_its_chunk": s["outside_block_range"] == 0,
        "forms_add_up": s["erc20_form"] + s["other_form"] == s["rows"],
        "classes_add_up": s["class_rows_total"] == s["erc20_form"],
        "spender_kinds_add_up": f["spender_contract"] + f["spender_inactive_eoa"]
        + f["spender_unresolved"] + f["spender_active_eoa"] == f["pairs"],
        "owner_kinds_add_up": f["then_owner_contract"] + f["then_owner_inactive_eoa"]
        + f["then_owner_unresolved"] + f["both_active_eoa"] == f["spender_active_eoa"],
        "candidates_add_up": f["both_active_eoa"] - f["exchange_spender_removed"]
        == f["candidate_pairs"] == n["raw"],
        "arms_nested": n["strict"] <= n["moderate"] <= n["raw"] and n["no_zero"] <= n["raw"]
        and n["no_counterfeit"] <= n["no_exact_counterfeit"] <= n["raw"]
        and n["moderate"] <= n["no_zero"] and n["moderate"] <= n["no_counterfeit"],
        "pairs_kept_within_candidates": all(arms[a]["pairs_kept"] + arms[a]["pairs_dropped_by_limit"]
                                            == n[a] for a in arms),
        "spot_check_has_no_mismatch": spot["mismatches"] == 0,
        "spot_check_reaches_every_source": every_source or not of_record,
    }
    return {"ok": all(checks.values()), "checks": checks,
            "independent_count_ranges_checked": spot["checked"],
            "independent_count_ranges_checked_by_chunk_source": reached,
            "spot_check_required_for_every_source": of_record}


def artefact_name(chain: str, labels: str, window: list, pilot: bool, ok: bool) -> str:
    name = f"self_authorization_{chain}"
    if labels != "dune":
        name += f"_{labels}"
    name += f"_w{window[0]}-{window[1]}"
    if pilot:
        name += "_PILOT"
    if not ok:
        name += "_VALIDATION_FAILED"
    return name + ".json"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None,
                    help="use only the newest N completed chunks (always a pilot)")
    ap.add_argument("--min-coverage", type=float, default=DEFAULT_MIN_COVERAGE)
    ap.add_argument("--of-record", action="store_true",
                    help="the pull has stopped and this is the run of record (see docstring)")
    ap.add_argument("--offline", action="store_true",
                    help="account kinds from the cache only; raise if one is missing")
    ap.add_argument("--spot-ranges", type=int, default=SPOT_RANGES,
                    help="block ranges to compare with eth_getLogs (0 disables)")
    a = ap.parse_args(argv)
    if a.of_record and a.limit_chunks:
        ap.error("--of-record and --limit-chunks exclude each other")
    chain_dir = Path(a.approvals_dir) / a.chain

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=a.offline)

    spot = None
    if a.spot_ranges > 0 and not a.offline:
        from src.token_meta import _rpc_batch, rpc_chain_for

        def spot(chunks):
            endpoints = spot_endpoints(a.chain, rpc_chain_for(a.chain))
            return spot_check(chunks, endpoints,
                              lambda calls, url: _rpc_batch(calls, url, retries=3), a.spot_ranges)

    result = run(a.chain, chain_dir, Path(a.results_dir), status_fn, a.labels, a.workers,
                 a.limit_chunks, a.min_coverage, spot=spot)
    result["run_status"] = "of record" if a.of_record else "pilot"
    result["validation"] = validate(result, a.of_record)
    result["manifest"] = manifest(chain_dir)
    out = Path(a.out_dir) / artefact_name(a.chain, a.labels, result["window"]["blocks"],
                                          not a.of_record, result["validation"]["ok"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{a.chain} [{result['run_status']}] window {result['window']['blocks']}: "
          f"validation {'ok' if result['validation']['ok'] else 'FAILED'}; "
          f"raw {result['arms']['raw']['entities']:,} entities, moderate "
          f"{result['arms']['moderate']['entities']:,}; upper bound "
          f"{result['reading_upper_bound']}, lower bound {result['reading_lower_bound']}, "
          f"verdict: {result['verdict']} -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
