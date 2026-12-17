#!/usr/bin/env python3
"""E10: Victor's airdrop multi-participation heuristic on raw and filtered Transfer records, with
the attribution of every forwarding record by its transaction.

Design of record: docs/EXPERIMENT_BREADTH.md, fixed on 2026-11-23 (decisions B1
to B5) and timestamped before the first run of this script on data. Its sections 3.1 to 3.7 are
restated here; where the two differ, the design governs and the difference is a defect.

Question
--------
Do records that a stranger can write reach the output of the third published heuristic, and which
property of a heuristic decides that? E3 ran deposit reuse, E4 self-authorization.

The heuristic as published (F. Victor, FC 2020, Section 5.2)
------------------------------------------------------------
1. A distribution is the set of Transfers of one token, from one source, with one fixed amount. It
   is an airdrop if it has at least 1,000 recipients and the median block difference between its
   consecutive transfers is below 2 ("at most one block, corresponding to about 15 seconds").
2. Recipients of an airdrop that forward the exact received amount to one address are clustered
   with it. The second hop must not be an exchange, a contract or an inactive account. Two
   recipients suffice (agg_min = 2).
3. Clusters are joined across airdrops; entities of more than 1,000 addresses are set aside.
The paper states no value filter and no token filter.

Declared deviations (design section 3.2)
----------------------------------------
X1 ERC-20-shaped Transfer rows only; mints are transfers from the zero address; the paper's Mint,
   Distr, Airdrop and Tokendrop events are not in the corpus; native-currency airdrops are unseen.
X2 Time. Primary: median gap between consecutive transfers (ordered by block, then log index) of
   at most 15 s by block timestamp. The literal rule (median below 2 blocks) runs beside it as a
   description.
X3 Exchange labels: the Dune list, pinned by commit (as E3 and E4).
X4 Account kinds from `account_status.py` (no code; nonce above zero = active), at lookup time.
X5 Amounts match exactly (256 bits). Zero is a fixed amount: raw keeps zero-amount distributions.
X6 A forward is a Transfer of the airdrop's token and amount from a recipient to a collector, at
   or after the block in which that recipient first received the airdrop. No upper time limit.
X7 The exchange, contract and inactivity conditions apply to the collector (the paper's text); the
   other reading of its Figure 4 (conditions on the recipients) is described, not implemented.
X8 No separate cap on aggregations: one of 1,000 or more recipients forms an entity above the
   cutoff anyway.
Also, as plain reading of "forward to a single address": a collector differs from the recipient
and is not the zero address.

Arms (design section 3.3)
-------------------------
Record sets, the heuristic re-run on each: raw (every row); moderate (value > 0, emitter not a
known impersonator, exact or decorated); strict (registry token, value > 0). A distribution is one
token and one amount, so these are filters on the airdrops. Attribution, on the candidate links of
raw: raw; no_forged (without forged links); owner_caused (owner-caused links only). After a
removal agg_min, the joining and the cutoff are applied again.

Evidence per forwarding record Transfer(r -> c, a) of token T (design section 3.4)
---------------------------------------------------------------------------------
  registry_positive       T in the registry and a > 0 (no lookup)             owner caused
  owner_sent              the transaction was sent by r                        owner caused
  owner_code              sent to r and not by r: r's delegated code ran      owner caused
  stranger_zero_transfer  registry, a = 0, neither sent by r nor to r, and the
                          transaction moves no positive amount of T out of r  not owner caused
  emitter_controlled      any other token, neither sent by r nor to r         no evidence
  unexplained             registry, a = 0, neither pattern above              no evidence
  no_receipt              no receipt, or the receipt lacks the record         no evidence
A link (r, c) takes the first class that applies over all its forwarding records in qualifying
aggregations: owner_caused (one owner-caused record), incomplete (one without a receipt), forged
(every record a stranger_zero_transfer), unresolved.

Readings (design section 3.5, fixed by the approval of 2026-11-23)
-----------------------------------------------------------------
Comparison: `self_authorization.compare` (shares of kept links, clustered addresses and entities
that differ; moves >= 0.01 on any, barely all < 0.001, small otherwise), on the output the method
keeps (entities of at most 1,000 addresses). The whole output is reported without a reading.
  E10-L (primary): lower bound raw vs no_forged, upper bound raw vs owner_caused; verdict of
        `approval_attribution.py` ("moves" if the lower bound moves; "not attributed" if only the
        upper bound does; otherwise the upper bound's reading).
  E10-F: raw vs moderate. moderate vs strict is the price of the sound filter, never pollution.
No reading is tested.

Inputs: the Transfer corpus `data/raw/hypersync/<chain>/chunk_*/{logs,blocks}.parquet`; token
sets (`edge_provenance.load_token_sets`); the Dune exchange list; account kinds (cache, then
public endpoints); receipts (cache `data/receipts_airdrop/<chain>.jsonl`, then the endpoints of
`approval_attribution.RECEIPT_ENDPOINTS`).
Outputs: `results/airdrop_<chain>_w<from>-<to>[_PILOT][_VALIDATION_FAILED].json`; scratch under
`/Volumes/Crucial X9/forged_edges_runs/<chain>/airdrop/`.
Checks (loud): rows with ERC-20 data in each of the three passes equal `total_erc20_transfers` of
the detection artefact (whole window only); every airdrop is recounted on its full 72-byte key, so
a hash collision can only let a row through; record sets and arms nested; link classes add up; a
collector whose kind is unresolved fails validation; a receipt counts only if it carries the hash
asked for and contains the record; a sample of 200 receipts is asked again elsewhere; the receipt
guard (design B5) stops before the lookups when more receipts are needed than allowed; every block
written to a scratch file carries its SHA-256 and is checked when read back (`scratch_guard.py`).
Failure modes: a block without a timestamp, a block or timestamp of 2^32 or more, a malformed
field (all raise); an endpoint that never answers leaves records `no_receipt` (validation fails).
Complexity: three scans of the corpus, O(rows), scratch about 30 bytes per row in pass 1.
Operational changes after the pilot (design section 3.6 allows them; outputs are unchanged and the
tests compare them with a plain reference): 24 November, after the run of record on Optimism was
stopped in pass 2 because the main process held every airdrop's recipients (a footprint of
68 GB and more), pass 2 writes each partition's recipients to disk and returns only their metadata,
the recipient entries are written to the pass-3 partitions by worker processes, the exact step no
longer copies the sorted records, and `--analyse-workers` bounds the pass-2 analysis. The same
version adds a description without a reading, `addresses_below_0x10000`: the account lookup
classes two precompiles of Arbitrum One as active EOAs, and the corpus holds transfers to them, so
they can be collectors; it counts what touches such an address and recomputes every comparison
without it. The run of record on Arbitrum One is repeated with this version so that both chains
come from one script; everything outside the new description must equal the first run. The first
run on Arbitrum One stopped at the receipt guard (5,048,565 transactions needed, 2,000,000
allowed), so this version also describes the needed receipts by the class of the forwarded record
(`receipts_needed_by_record_class`, written in a stopped run too) and takes `--receipt-guard`, whose
value and the design's value are recorded in the manifest; a value other than B5's departs
from the design. 25 November (version 3, design addendum of that day): on the external drive one
512 KiB cluster of a newly written scratch file read back different from what was written, so the
scratch files are now written and read through the guarded copies of the partition writer and
reader in `scratch_guard.py` (same layout and bytes; a difference stops the run), and the manifest
records the SHA-256 of every module of the repository the run loaded, at the start and at the end.
Limitations: no ground truth of common control; emitter-controlled is not forgery; airdrop
identification may admit non-airdrops (Victor's own caveat), reported by token class; account
kinds at lookup time; whole history without later ordering beyond X6.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import sys
import time
from collections import Counter, defaultdict
from multiprocessing import get_context
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import deposit_reuse as dr  # noqa: E402
import edge_provenance as ep  # noqa: E402
import scratch_guard as sg  # noqa: E402
import self_authorization as sa  # noqa: E402

ROOT = HERE.parent
REPO = HERE.parents[2]
DESIGN = ROOT / "docs" / "EXPERIMENT_BREADTH.md"
# Impersonator lists (<chain>_fake_tokens.csv) and detection totals live in the repository's
# results/, as for every other script of the tree; the tree's own results/ holds the artefacts.
TOKEN_RESULTS = REPO / "results"
MIN_RECIPIENTS = 1_000
MAX_MEDIAN_GAP_SECONDS = 15
LITERAL_MEDIAN_BLOCKS_BELOW = 2
AGG_MIN = 2
ENTITY_CAP = 1_000
N_PARTITIONS = 256
BATCH_ROWS = 500_000
RECEIPT_GUARD = {"arbitrum-one": 2_000_000, "optimism": 300_000}   # design decision B5
AUDIT_SAMPLE, AUDIT_SEED = 200, 20261123
# Passes of the audit and the pause between them. The pilot of 23 November asked each sampled
# receipt once: the second Arbitrum endpoint answered 120 of 200, the rest unchecked.
AUDIT_PASSES, AUDIT_PAUSE_SECONDS = 6, 10
SCRATCH = Path("/Volumes/Crucial X9/forged_edges_runs")
SCAN_COLUMNS = ["address", "data", "topic1", "topic2", "block_number", "log_index",
                "transaction_hash"]
TOKEN_CLASSES = ("registry", "exact_impersonator", "decorated_impersonator", "other")
REGISTRY_POSITIVE, OWNER_SENT, OWNER_CODE = "registry_positive", "owner_sent", "owner_code"
STRANGER, EMITTER, UNEXPLAINED, NO_RECEIPT = ("stranger_zero_transfer", "emitter_controlled",
                                              "unexplained", "no_receipt")
KINDS = (REGISTRY_POSITIVE, OWNER_SENT, OWNER_CODE, STRANGER, EMITTER, UNEXPLAINED, NO_RECEIPT)
OWNER_EVIDENCE = frozenset({REGISTRY_POSITIVE, OWNER_SENT, OWNER_CODE})
OWNER_CAUSED, INCOMPLETE, FORGED, UNRESOLVED = "owner_caused", "incomplete", "forged", "unresolved"
LINK_CLASSES = (OWNER_CAUSED, INCOMPLETE, FORGED, UNRESOLVED)
U32 = 2 ** 32

P1 = np.dtype([("h", "<u8"), ("rh", "<u8"), ("block", "<u4"), ("ts", "<u4"), ("li", "<u4")])
P2 = np.dtype([("src", "V20"), ("tok", "V20"), ("amt", "V32"), ("rcp", "V20"), ("block", "<u4"),
               ("ts", "<u4"), ("li", "<u4")])
RA = np.dtype([("r", "V20"), ("tok", "V20"), ("amt", "V32"), ("aid", "<u4"), ("first", "<u4")])
FW = np.dtype([("r", "V20"), ("c", "V20"), ("tok", "V20"), ("amt", "V32"), ("block", "<u4"),
               ("li", "<u4"), ("tx", "V32")])
FWA = np.dtype([("aid", "<u4"), ("r", "V20"), ("c", "V20"), ("block", "<u4"), ("li", "<u4"),
                ("tx", "V32")])


# ================================================================================================
# Pure helpers
# ================================================================================================
def bytes_of(rec: np.ndarray, name: str) -> np.ndarray:
    """A fixed-width byte field of a record array as an (n, width) uint8 matrix."""
    width = rec.dtype[name].itemsize
    return np.ascontiguousarray(rec[name]).view(np.uint8).reshape(-1, width)


def row_hash(mat: np.ndarray) -> np.ndarray:
    """64-bit pre-filter hash of the rows of an (n, w) uint8 matrix (zero-padded to a multiple of
    8 bytes). Never decides a match."""
    mat = np.ascontiguousarray(mat, dtype=np.uint8)
    pad = (-mat.shape[1]) % 8
    if pad:
        mat = np.concatenate([mat, np.zeros((len(mat), pad), np.uint8)], axis=1)
    return dr.key_hash(mat)


def in_sorted(values: np.ndarray, sorted_arr: np.ndarray) -> np.ndarray:
    """Boolean mask: which values occur in a sorted array."""
    if len(sorted_arr) == 0 or len(values) == 0:
        return np.zeros(len(values), dtype=bool)
    pos = np.searchsorted(sorted_arr, values)
    return (pos < len(sorted_arr)) & (sorted_arr[np.minimum(pos, len(sorted_arr) - 1)] == values)


def median_gaps(blocks: np.ndarray, li: np.ndarray, ts: np.ndarray) -> tuple[float, float]:
    """(median gap in seconds, median gap in blocks) between consecutive transfers, ordered by
    block then log index. Needs at least two transfers."""
    if len(blocks) < 2:
        raise ValueError("a median gap needs at least two transfers")
    order = np.lexsort((li, blocks))
    b, t = blocks[order].astype(np.int64), ts[order].astype(np.int64)
    return float(np.median(np.diff(t))), float(np.median(np.diff(b)))


def timing_flags(med_seconds: float, med_blocks: float) -> tuple[bool, bool]:
    """(primary rule X2, literal rule) for one distribution."""
    return med_seconds <= MAX_MEDIAN_GAP_SECONDS, med_blocks < LITERAL_MEDIAN_BLOCKS_BELOW


def group_bounds(sorted_keys: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """(starts, ends) of runs of equal values in a sorted 1-d array."""
    if len(sorted_keys) == 0:
        return np.zeros(0, np.int64), np.zeros(0, np.int64)
    change = np.flatnonzero(sorted_keys[1:] != sorted_keys[:-1]) + 1
    starts = np.concatenate([[0], change])
    return starts, np.append(starts[1:], len(sorted_keys))


def candidate_hashes(rec: np.ndarray) -> np.ndarray:
    """Pass-1 hashes whose group has at least MIN_RECIPIENTS distinct recipient hashes and passes
    either timing rule. A collision can only add a candidate; pass 2 decides on the full key."""
    if len(rec) == 0:
        return np.zeros(0, np.uint64)
    order = np.lexsort((rec["li"], rec["block"], rec["h"]))
    r = rec[order]
    starts, ends = group_bounds(r["h"])
    big = (ends - starts) >= MIN_RECIPIENTS
    out = []
    for s, e in zip(starts[big].tolist(), ends[big].tolist()):
        g = r[s:e]
        if len(np.unique(g["rh"])) < MIN_RECIPIENTS:
            continue
        med_s, med_b = median_gaps(g["block"], g["li"], g["ts"])
        if any(timing_flags(med_s, med_b)):
            out.append(g["h"][0])
    return np.array(sorted(out), dtype=np.uint64)


def exact_airdrops(rec: np.ndarray) -> list[dict]:
    """Airdrops among pass-2 rows, decided on the full (source, token, amount) key. Each: key
    bytes, counts, median gaps, the two timing flags, and its recipients with the first block in
    which each received it."""
    if len(rec) == 0:
        return []
    keys = np.concatenate([bytes_of(rec, "src"), bytes_of(rec, "tok"), bytes_of(rec, "amt")], 1)
    _, inv = dr.unique_rows(keys, return_inverse=True)
    order = np.lexsort((rec["li"], rec["block"], inv))
    starts, ends = group_bounds(inv[order])
    out = []
    for s, e in zip(starts.tolist(), ends.tolist()):
        if e - s < MIN_RECIPIENTS:
            continue
        g = rec[order[s:e]]
        rcp = bytes_of(g, "rcp")
        urcp, rinv = dr.unique_rows(rcp, return_inverse=True)
        if len(urcp) < MIN_RECIPIENTS:
            continue
        med_s, med_b = median_gaps(g["block"], g["li"], g["ts"])
        primary, literal = timing_flags(med_s, med_b)
        if not (primary or literal):
            continue
        first = np.full(len(urcp), np.iinfo(np.uint32).max, dtype=np.uint32)
        np.minimum.at(first, rinv, g["block"])
        out.append({"key": keys[order[s]].tobytes(), "transfers": int(e - s),
                    "recipients": int(len(urcp)), "median_gap_seconds": med_s,
                    "median_gap_blocks": med_b, "primary": bool(primary),
                    "literal": bool(literal), "rcp": urcp, "first": first})
    return out


def join_forwards(fw: np.ndarray, ra: np.ndarray) -> np.ndarray:
    """Forward records: rows of `fw` whose (r, token, amount) equals an airdrop recipient entry of
    `ra` exactly and whose block is at or after that recipient's first receipt (X6). One output
    row per (forward row, airdrop)."""
    if len(fw) == 0 or len(ra) == 0:
        return np.zeros(0, dtype=FWA)
    kf = np.concatenate([bytes_of(fw, "r"), bytes_of(fw, "tok"), bytes_of(fw, "amt")], 1)
    kr = np.concatenate([bytes_of(ra, "r"), bytes_of(ra, "tok"), bytes_of(ra, "amt")], 1)
    index = defaultdict(list)
    for i, k in enumerate(map(bytes, kr)):
        index[k].append(i)
    rows = []
    for j, k in enumerate(map(bytes, kf)):
        for i in index.get(k, ()):
            if fw["block"][j] >= ra["first"][i]:
                rows.append((ra["aid"][i], fw["r"][j], fw["c"][j], fw["block"][j], fw["li"][j],
                             fw["tx"][j]))
    return np.array(rows, dtype=FWA) if rows else np.zeros(0, dtype=FWA)


def aggregate(aid: np.ndarray, r: np.ndarray, c: np.ndarray, agg_min: int = AGG_MIN):
    """Step 2 on integer ids. Returns (links as an (m, 2) array of distinct (r, c), number of
    qualifying aggregations, mask of the triples that belong to one)."""
    aid, r, c = (np.asarray(x, np.int64) for x in (aid, r, c))
    if len(aid) == 0:
        return np.zeros((0, 2), np.int64), 0, np.zeros(0, bool)
    trip = np.unique(np.stack([aid, c, r], axis=1), axis=0)
    ac, cnt = np.unique(trip[:, :2], axis=0, return_counts=True)
    good = ac[cnt >= agg_min]
    good_set = {tuple(x) for x in good.tolist()}
    in_agg = np.fromiter(((a, cc) in good_set for a, cc in zip(aid.tolist(), c.tolist())),
                         dtype=bool, count=len(aid))
    sel = np.fromiter(((a, cc) in good_set for a, cc in trip[:, :2].tolist()), dtype=bool,
                      count=len(trip))
    links = np.unique(trip[sel][:, [2, 1]], axis=0) if sel.any() else np.zeros((0, 2), np.int64)
    return links, int(len(good)), in_agg


def cluster(links: np.ndarray, n_nodes: int, cap: int = ENTITY_CAP) -> dict:
    """Step 3: connected components of the links; entities above `cap` addresses set aside. The
    result has the fields `self_authorization.compare` reads (ko, ks, member, labels, sizes,
    summary), restricted to the kept entities, plus the whole output's counts."""
    from scipy.sparse import coo_matrix
    from scipy.sparse.csgraph import connected_components

    links = np.asarray(links, np.int64).reshape(-1, 2)
    labels = np.full(n_nodes, -1, dtype=np.int64)
    member = np.zeros(n_nodes, dtype=bool)
    sizes = np.zeros(0, dtype=np.int64)
    whole = {"links": int(len(links)), "addresses": 0, "entities": 0}
    if len(links):
        g = coo_matrix((np.ones(len(links), np.int8), (links[:, 0], links[:, 1])),
                       shape=(n_nodes, n_nodes))
        _, lab = connected_components(g, directed=False)
        used = np.zeros(n_nodes, dtype=bool)
        used[links[:, 0]] = True
        used[links[:, 1]] = True
        full_sizes = np.bincount(lab[used], minlength=int(lab.max()) + 1)
        whole.update(addresses=int(used.sum()), entities=int((full_sizes > 0).sum()))
        kept_label = full_sizes <= cap
        member = used & kept_label[lab]
        labels[member] = lab[member]
        sizes = np.where(kept_label, full_sizes, 0)
        keep = member[links[:, 0]]
        ko, ks = links[keep, 0], links[keep, 1]
    else:
        ko = ks = np.zeros(0, np.int64)
        full_sizes = np.zeros(0, np.int64)
    real = sizes[sizes > 0]
    set_aside = full_sizes[full_sizes > cap]
    return {"ko": ko, "ks": ks, "labels": labels, "member": member, "sizes": sizes,
            "summary": {"links_kept": int(len(ko)), "addresses": int(member.sum()),
                        "entities": int(len(real)),
                        "entities_of_two": int((real == 2).sum()),
                        "entities_of_three_to_ten": int(((real >= 3) & (real <= 10)).sum()),
                        "entities_over_ten": int((real > 10).sum()),
                        "largest_entity": int(real.max()) if len(real) else 0,
                        "entities_set_aside": int(len(set_aside)),
                        "addresses_set_aside": int(set_aside.sum()),
                        "whole_output": whole}}


def token_class(token_hex: str, registry: set, exact: set, decorated: set) -> str:
    t = token_hex.lower()
    if t in registry:
        return "registry"
    if t in exact:
        return "exact_impersonator"
    if t in decorated:
        return "decorated_impersonator"
    return "other"


def reduce_receipt(rec: dict) -> dict:
    """What E10 needs from a receipt: sender, recipient (None for a creation) and the ERC-20
    Transfer logs as [log index, token, from, to, value hex]. Addresses lower case."""
    transfers = []
    for g in rec["logs"]:
        topics = [t.lower() for t in g["topics"]]
        if len(topics) != 3 or topics[0] != aa.TRANSFER_TOPIC0 or len(g["data"]) != 66:
            continue
        transfers.append([int(g["logIndex"], 16), g["address"].lower(), "0x" + topics[1][-40:],
                          "0x" + topics[2][-40:], g["data"].lower()])
    to = rec.get("to")
    return {"from": rec["from"].lower(), "to": to.lower() if to else None, "transfers": transfers}


def receipt_has(receipt: dict, li: int, token: str, r: str, c: str, value_hex: str) -> bool:
    return [li, token, r, c, value_hex] in receipt["transfers"]


def positive_out(receipt: dict, token: str, r: str) -> bool:
    """Does the transaction move a positive amount of `token` out of `r`?"""
    return any(t[1] == token and t[2] == r and int(t[4], 16) > 0 for t in receipt["transfers"])


def forward_kind(r: str, token: str, c: str, li: int, value_hex: str, registry: bool,
                 receipt: dict | None) -> str:
    """Evidence kind of one forwarding record (design section 3.4)."""
    zero = int(value_hex, 16) == 0
    if registry and not zero:
        return REGISTRY_POSITIVE
    if receipt is None or not receipt_has(receipt, li, token, r, c, value_hex):
        return NO_RECEIPT
    if receipt["from"] == r:
        return OWNER_SENT
    if receipt["to"] == r:
        return OWNER_CODE
    if not registry:
        return EMITTER
    return UNEXPLAINED if positive_out(receipt, token, r) else STRANGER


def link_class(kinds) -> str:
    kinds = list(kinds)
    if any(k in OWNER_EVIDENCE for k in kinds):
        return OWNER_CAUSED
    if any(k == NO_RECEIPT for k in kinds):
        return INCOMPLETE
    if kinds and all(k == STRANGER for k in kinds):
        return FORGED
    return UNRESOLVED


# ================================================================================================
# Receipts (own reduction; endpoints and batch limits of approval_attribution)
# ================================================================================================
def ask_receipts(hashes: list[str], url: str, call) -> dict[str, dict]:
    calls = [{"jsonrpc": "2.0", "id": j, "method": "eth_getTransactionReceipt", "params": [h]}
             for j, h in enumerate(hashes)]
    out = {}
    for item in call(calls, url) or []:
        if not (isinstance(item, dict) and isinstance(item.get("result"), dict)):
            continue
        j, rec = item.get("id"), item["result"]
        if not isinstance(j, int) or not 0 <= j < len(hashes):
            continue
        if str(rec.get("transactionHash", "")).lower() != hashes[j].lower():
            continue
        try:
            out[hashes[j]] = reduce_receipt(rec)
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
    return out


def fetch_receipts(hashes: list[str], endpoints: list[str], call, cache_path: Path | None,
                   offline: bool, passes: int = aa.RECEIPT_PASSES, log=print):
    """Reduced receipts from the cache, then from the endpoints, each pass over every endpoint
    for what is still missing; cached with the endpoint that served it."""
    cache = aa.load_cache(cache_path) if cache_path else {}
    have = {h: cache[h] for h in hashes if h in cache}
    stats = {"transactions": len(hashes), "from_cache": len(have), "fetched": 0,
             "by_endpoint": Counter()}
    if not offline:
        sink = None
        if cache_path:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            sink = cache_path.open("a", encoding="utf-8")
        try:
            for _ in range(passes):
                for url in endpoints:
                    todo = [h for h in hashes if h not in have]
                    if not todo:
                        break
                    step = aa.receipt_batch(url)
                    for i in range(0, len(todo), step):
                        for h, rec in ask_receipts(todo[i:i + step], url, call).items():
                            have[h] = {"tx": h, "endpoint": url, "receipt": rec}
                            stats["fetched"] += 1
                            stats["by_endpoint"][url] += 1
                            if sink:
                                sink.write(json.dumps(have[h], separators=(",", ":")) + "\n")
                    log(f"receipts: {len(have):,} of {len(hashes):,} after {url}")
        finally:
            if sink:
                sink.close()
    stats["missing"] = len(hashes) - len(have)
    stats["by_endpoint"] = dict(stats["by_endpoint"])
    return have, stats


def audit_receipts(have: dict, endpoints: list[str], call, sample: int = AUDIT_SAMPLE,
                   seed: int = AUDIT_SEED, passes: int = AUDIT_PASSES,
                   pause: float = AUDIT_PAUSE_SECONDS, sleep=time.sleep) -> dict:
    """Ask a fixed sample again from an endpoint other than the one that served each, up to
    `passes` times over the endpoints with `pause` seconds between passes, for what is still
    unchecked; a difference raises. Never asks the endpoint that served a receipt."""
    picked = random.Random(seed).sample(sorted(have), min(sample, len(have)))
    done = set()
    used = 0
    for p in range(passes):
        if len(done) == len(picked):
            break
        if p and pause:
            sleep(pause)
        used = p + 1
        for url in endpoints:
            todo = [h for h in picked if have[h]["endpoint"] != url and h not in done]
            step = aa.receipt_batch(url)
            for i in range(0, len(todo), step):
                for h, rec in ask_receipts(todo[i:i + step], url, call).items():
                    if rec != have[h]["receipt"]:
                        raise RuntimeError(f"receipt audit: {h} differs between "
                                           f"{have[h]['endpoint']} and {url}; nothing is written")
                    done.add(h)
    return {"sampled": len(picked), "checked": len(done), "not_checked": len(picked) - len(done),
            "contradicted": 0, "passes": used}


# ================================================================================================
# Passes over the corpus (worker processes)
# ================================================================================================
_G: dict = {}


def _init(parts_dir: str, H: str | None):
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)
    _G.update(parts=parts_dir, H=np.load(H, mmap_mode="r") if H else None)


def _erc20_batches(lp: str, st: dict):
    """ERC-20-shaped rows of one logs file, batch by batch, with the counts of validation."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq
    for b in pq.ParquetFile(lp).iter_batches(batch_size=BATCH_ROWS, columns=SCAN_COLUMNS):
        data = b.column("data")
        st["rows"] += b.num_rows
        st["nonempty_data"] += pc.sum(pc.not_equal(data, "0x")).as_py() or 0
        sub = b.filter(pc.and_(pc.equal(pc.utf8_length(data), ep.ERC20_DATA_HEXLEN),
                               pc.and_(pc.is_valid(b.column("topic1")),
                                       pc.is_valid(b.column("topic2")))))
        if sub.num_rows:
            st["erc20"] += sub.num_rows
            yield sub


def _decoded(sub):
    s20, _ = ep.topic_addresses(sub.column("topic1"))
    r20, _ = ep.topic_addresses(sub.column("topic2"))
    tok = dr._decode_addr(sub.column("address"))
    amt = dr._decode_amount(sub.column("data"))
    blocks = sub.column("block_number").to_numpy(zero_copy_only=False).astype(np.uint64)
    if len(blocks) and int(blocks.max()) >= U32:
        raise ValueError("block number of 2^32 or more")
    li = sub.column("log_index").to_numpy(zero_copy_only=False).astype(np.uint64)
    return s20, r20, tok, amt, blocks, li


def _times(lp: str, blocks: np.ndarray, cache: dict) -> np.ndarray:
    if "nums" not in cache:
        cache["nums"], cache["ts"] = dr.block_timestamps(Path(lp).parent)
    ts = dr.lookup_ts(cache["nums"], cache["ts"], blocks)
    if len(ts) and int(ts.max()) >= U32:
        raise ValueError("timestamp of 2^32 or more")
    return ts


def _partition(h: np.ndarray) -> np.ndarray:
    return (h % np.uint64(N_PARTITIONS)).astype(np.int64)


def scan_pass1(lp: str) -> dict:
    """Every ERC-20 row -> (hash of source/token/amount, hash of recipient, block, time, log
    index), partitioned by the first hash."""
    st, cache = {"rows": 0, "nonempty_data": 0, "erc20": 0, "written": 0}, {}
    for sub in _erc20_batches(lp, st):
        s20, r20, tok, amt, blocks, li = _decoded(sub)
        h = row_hash(np.concatenate([s20, tok, amt], axis=1))
        rec = np.empty(len(h), dtype=P1)
        rec["h"], rec["rh"] = h, row_hash(r20)
        rec["block"], rec["ts"], rec["li"] = blocks, _times(lp, blocks, cache), li
        sg.append_records(rec.view(np.uint8).reshape(-1, P1.itemsize), _partition(h),
                          _G["parts"], os.getpid())
        st["written"] += len(rec)
    return st


def scan_pass2(lp: str) -> dict:
    """Rows whose pass-1 hash is a candidate, in full, partitioned by that hash."""
    st, cache = {"rows": 0, "nonempty_data": 0, "erc20": 0, "written": 0}, {}
    H = _G["H"]
    for sub in _erc20_batches(lp, st):
        s20, r20, tok, amt, blocks, li = _decoded(sub)
        h = row_hash(np.concatenate([s20, tok, amt], axis=1))
        hit = in_sorted(h, H)
        if not hit.any():
            continue
        rec = np.empty(int(hit.sum()), dtype=P2)
        for name, mat in (("src", s20), ("tok", tok), ("amt", amt), ("rcp", r20)):
            rec[name] = np.ascontiguousarray(mat[hit]).view(f"V{mat.shape[1]}").ravel()
        rec["block"], rec["li"] = blocks[hit], li[hit]
        rec["ts"] = _times(lp, blocks[hit], cache)
        sg.append_records(rec.view(np.uint8).reshape(-1, P2.itemsize), _partition(h[hit]),
                          _G["parts"], os.getpid())
        st["written"] += len(rec)
    return st


def scan_pass3(lp: str) -> dict:
    """Rows whose (sender, token, amount) hash is an airdrop recipient's: possible forwards."""
    import pyarrow.compute as pc
    st = {"rows": 0, "nonempty_data": 0, "erc20": 0, "written": 0}
    RH = _G["H"]
    for sub in _erc20_batches(lp, st):
        s20, r20, tok, amt, blocks, li = _decoded(sub)
        h = row_hash(np.concatenate([s20, tok, amt], axis=1))
        hit = in_sorted(h, RH)
        if not hit.any():
            continue
        idx = np.flatnonzero(hit)
        txm = ep.hex_to_bytes(ep.fixed_width_matrix(
            pc.utf8_lower(sub.column("transaction_hash").take(idx)), 66)[:, 2:])
        rec = np.empty(len(idx), dtype=FW)
        for name, mat in (("r", s20[idx]), ("c", r20[idx]), ("tok", tok[idx]), ("amt", amt[idx]),
                          ("tx", txm)):
            rec[name] = np.ascontiguousarray(mat).view(f"V{mat.shape[1]}").ravel()
        rec["block"], rec["li"] = blocks[idx], li[idx]
        sg.append_records(rec.view(np.uint8).reshape(-1, FW.itemsize), _partition(h[idx]),
                          _G["parts"], os.getpid())
        st["written"] += len(rec)
    return st


def read_part(part_dir: Path, dtype: np.dtype) -> np.ndarray:
    if not Path(part_dir).is_dir():
        return np.zeros(0, dtype=dtype)
    raw = sg.read_records(part_dir, dtype.itemsize)
    return np.ascontiguousarray(raw).view(dtype).ravel()


def analyse_p1(part_dir: str) -> np.ndarray:
    return candidate_hashes(read_part(Path(part_dir), P1))


def analyse_p2(args) -> list[dict]:
    """Airdrops of one pass-2 partition. Their recipients and first blocks go to
    `<ad_dir>/s<src>.npz`; the metadata comes back with `src` and `idx` (its position in that
    file), so the main process never holds the recipient arrays (24 November: on Optimism they
    exceeded the machine's memory)."""
    part_dir, ad_dir, src = args
    found = exact_airdrops(read_part(Path(part_dir), P2))
    if found:
        np.savez(Path(ad_dir) / f"s{src:04d}.npz",
                 keys=np.array([np.frombuffer(a["key"], np.uint8) for a in found]),
                 counts=np.array([len(a["rcp"]) for a in found], np.int64),
                 rcp=np.concatenate([a["rcp"] for a in found]),
                 first=np.concatenate([a["first"] for a in found]))
    meta = []
    for i, a in enumerate(found):
        m = {k: v for k, v in a.items() if k not in ("rcp", "first")}
        m["src"], m["idx"] = src, i
        meta.append(m)
    return meta


def write_ra(args) -> tuple[int, np.ndarray]:
    """Recipient entries (RA) of the airdrops of one pass-2 partition, with their global airdrop
    ids `aids` (in the order of the file), appended to the RA partitions under the writer tag
    `src`. Returns the number of entries and their distinct row hashes."""
    ad_file, ra_dir, src, aids = args
    with np.load(ad_file) as z:
        keys, counts, rcp, first = z["keys"], z["counts"], z["rcp"], z["first"]
    rec = np.empty(int(counts.sum()), dtype=RA)
    rec["r"] = np.ascontiguousarray(rcp).view("V20").ravel()
    rec["tok"] = np.repeat(np.ascontiguousarray(keys[:, 20:40]).view("V20").ravel(), counts)
    rec["amt"] = np.repeat(np.ascontiguousarray(keys[:, 40:72]).view("V32").ravel(), counts)
    rec["aid"] = np.repeat(np.asarray(aids, np.uint32), counts)
    rec["first"] = first
    if len(rec) == 0:
        return 0, np.zeros(0, np.uint64)
    rh = row_hash(np.concatenate([bytes_of(rec, "r"), bytes_of(rec, "tok"), bytes_of(rec, "amt")], 1))
    sg.append_records(rec.view(np.uint8).reshape(-1, RA.itemsize), _partition(rh), ra_dir, src)
    return len(rec), np.unique(rh)


def join_part(args) -> np.ndarray:
    fw_dir, ra_dir = args
    return join_forwards(read_part(Path(fw_dir), FW), read_part(Path(ra_dir), RA))


def _sum(stats: list[dict]) -> dict:
    out = Counter()
    for s in stats:
        out.update(s)
    return dict(out)


# ================================================================================================
# Orchestration
# ================================================================================================
def detection_total(chain: str) -> int:
    return int(json.loads((TOKEN_RESULTS / f"{chain}_detection.json").read_text())
               ["total_erc20_transfers"])


def window_logs(chain_dir: Path, last_chunks: int | None) -> tuple[list[str], list[int], bool]:
    logs, skipped = ep.completed_logs(chain_dir)
    if skipped:
        raise RuntimeError(f"incomplete Transfer chunks: {skipped}")
    if not logs:
        raise FileNotFoundError(f"no Transfer chunk under {chain_dir}")
    pilot = last_chunks is not None
    if pilot:
        logs = logs[-last_chunks:]
    lo = sa.chunk_bounds(Path(logs[0]).parent.name)[0]
    hi = sa.chunk_bounds(Path(logs[-1]).parent.name)[1]
    return logs, [lo, hi], pilot


def run_passes(logs: list[str], scratch: Path, workers: int, log=print,
               analyse_workers: int | None = None) -> dict:
    """Passes 1 to 3 and the exact steps between them. Returns airdrops (metadata only) and forward
    records. `analyse_workers` (default `workers`) bounds the pass-2 analysis, whose largest
    partitions need tens of GB each."""
    ctx = get_context("spawn")
    aw = analyse_workers or workers
    p1, p2, p3, rad, ad = (scratch / x for x in ("p1", "p2", "p3", "ra", "ad"))
    for d in (p1, p2, p3, rad, ad):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
    t = time.time()
    with ctx.Pool(workers, initializer=_init, initargs=(str(p1), None)) as pool:
        s1 = _sum(pool.map(scan_pass1, logs, chunksize=1))
    with ctx.Pool(workers) as pool:
        cand = pool.map(analyse_p1, [str(p1 / f"p{p:04d}") for p in range(N_PARTITIONS)])
    H = np.unique(np.concatenate(cand)) if cand else np.zeros(0, np.uint64)
    np.save(scratch / "H.npy", H)
    shutil.rmtree(p1)
    log(f"pass 1: {s1['erc20']:,} ERC-20 rows, {len(H):,} candidate hashes ({time.time()-t:.0f}s)")
    with ctx.Pool(workers, initializer=_init, initargs=(str(p2), str(scratch / "H.npy"))) as pool:
        s2 = _sum(pool.map(scan_pass2, logs, chunksize=1))
    with ctx.Pool(aw) as pool:
        found = [a for part in pool.map(analyse_p2, [(str(p2 / f"p{p:04d}"), str(ad), p)
                                                       for p in range(N_PARTITIONS)]) for a in part]
    found.sort(key=lambda a: a["key"])
    by_src = defaultdict(list)
    for aid, a in enumerate(found):
        by_src[a["src"]].append((a["idx"], aid))
    jobs = [(str(ad / f"s{src:04d}.npz"), str(rad), src,
             np.array([aid for _, aid in sorted(lst)], np.uint32)) for src, lst in sorted(by_src.items())]
    with ctx.Pool(aw) as pool:
        written = pool.map(write_ra, jobs, chunksize=1)
    n_ra = sum(n for n, _ in written)
    rh = np.unique(np.concatenate([h for _, h in written])) if written else np.zeros(0, np.uint64)
    np.save(scratch / "RH.npy", rh)
    shutil.rmtree(ad)
    log(f"pass 2: {len(found):,} airdrops, {n_ra:,} recipient entries ({time.time()-t:.0f}s)")
    with ctx.Pool(workers, initializer=_init, initargs=(str(p3), str(scratch / "RH.npy"))) as pool:
        s3 = _sum(pool.map(scan_pass3, logs, chunksize=1))
    with ctx.Pool(workers) as pool:
        joined = pool.map(join_part, [(str(p3 / f"p{p:04d}"), str(rad / f"p{p:04d}"))
                                      for p in range(N_PARTITIONS)])
    fwd = np.concatenate(joined) if joined else np.zeros(0, dtype=FWA)
    for d in (p2, p3, rad):
        shutil.rmtree(d)
    log(f"pass 3: {s3['written']:,} rows matched by hash, {len(fwd):,} forward records "
        f"({time.time()-t:.0f}s)")
    return {"scan": {"pass1": s1, "pass2": s2, "pass3": s3}, "airdrops": found, "forwards": fwd}


def arm_output(trip: dict, keep: np.ndarray, n_nodes: int) -> tuple[dict, np.ndarray]:
    """The heuristic on the triples selected by `keep`: aggregation, then entities."""
    links, n_agg, in_agg = aggregate(trip["aid"][keep], trip["r"][keep], trip["c"][keep])
    out = cluster(links, n_nodes)
    out["summary"]["aggregations"] = n_agg
    out["summary"]["candidate_links"] = int(len(links))
    return out, links


def need_breakdown(rec_keys: dict, aid: np.ndarray, a_cls: np.ndarray,
                   a_zero: np.ndarray) -> dict:
    """Description of the receipts the attribution needs, by the class of the forwarded record:
    token class of the airdrop, and zero or positive amount. For each class it gives the
    distinct records and the distinct transactions that carry one; a transaction with records of
    two classes counts in both, so the transactions do not add up to `receipts_needed`.
    Registry records of positive amount need no receipt and are counted under `no_receipt_needed`.
    Pure; O(records)."""
    recs, txs = Counter(), defaultdict(set)
    for (txb, _li), j in rec_keys.items():
        cls = TOKEN_CLASSES[int(a_cls[aid[j]])] + ("_zero" if a_zero[aid[j]] else "_positive")
        if cls == "registry_positive":
            cls = "no_receipt_needed"
        recs[cls] += 1
        txs[cls].add(txb)
    return {c: {"records": recs[c], "transactions": len(txs[c])} for c in sorted(recs)}


def analyse(chain: str, passes: dict, status_fn, receipts_fn, exch: np.ndarray, token_sets,
            guard: int, log=print) -> dict:
    """Everything after the passes: collectors, arms, attribution, comparisons, descriptions."""
    registry, exact, decorated = (set(x) for x in token_sets)
    found, fwd = passes["airdrops"], passes["forwards"]
    a_cls = np.array([TOKEN_CLASSES.index(token_class("0x" + a["key"][20:40].hex(), registry,
                                                       exact, decorated)) for a in found], np.int64)
    a_zero = np.array([not any(a["key"][40:72]) for a in found], dtype=bool)
    a_primary = np.array([a["primary"] for a in found], dtype=bool)
    a_literal = np.array([a["literal"] for a in found], dtype=bool)
    out = {"airdrops": {
        "primary": int(a_primary.sum()), "literal": int(a_literal.sum()),
        "both": int((a_primary & a_literal).sum()),
        "primary_by_token_class": {c: int(((a_cls == i) & a_primary).sum())
                                   for i, c in enumerate(TOKEN_CLASSES)},
        "primary_zero_amount": int((a_zero & a_primary).sum()),
        "literal_by_token_class": {c: int(((a_cls == i) & a_literal).sum())
                                   for i, c in enumerate(TOKEN_CLASSES)},
        "primary_recipients": int(sum(a["recipients"] for a in found if a["primary"]))}}
    # collectors: not the recipient, not the zero address, not an exchange (X7)
    r20 = np.ascontiguousarray(fwd["r"]).view(np.uint8).reshape(-1, 20)
    c20 = np.ascontiguousarray(fwd["c"]).view(np.uint8).reshape(-1, 20)
    ok = ~((r20 == c20).all(axis=1) | ep.systemic(c20, 20) | dr.rows_in(c20, exch))
    fwd, r20, c20 = fwd[ok], r20[ok], c20[ok]
    nodes, inv = dr.unique_rows(np.concatenate([r20, c20]), return_inverse=True)
    n_nodes = len(nodes)
    trip = {"aid": fwd["aid"].astype(np.int64), "r": inv[:len(fwd)], "c": inv[len(fwd):]}
    _, _, in_any = aggregate(trip["aid"], trip["r"], trip["c"]) if len(fwd) else (None, 0, ok[:0])
    coll = np.unique(trip["c"][in_any]) if len(fwd) else np.zeros(0, np.int64)
    codes, kstats = sa.kind_codes(nodes[coll], status_fn)
    active = np.zeros(n_nodes, dtype=bool)
    active[coll[codes == sa.IS_ACTIVE]] = True
    unresolved = int((codes == sa.UNRESOLVED).sum())
    out["forward_records"] = {"matched": int(ok.size), "after_collector_rules": int(len(fwd))}
    out["collectors"] = {"looked_up": int(len(coll)), "active_eoa": int(active[coll].sum()),
                         "unresolved": unresolved, "lookup": kstats}
    base = active[trip["c"]] if len(fwd) else np.zeros(0, bool)
    aid = trip["aid"]
    raw_sel = base & a_primary[aid]
    not_impersonator = np.isin(a_cls[aid], [TOKEN_CLASSES.index("registry"),
                                            TOKEN_CLASSES.index("other")])
    arms_sel = {"raw": raw_sel,
                "moderate": raw_sel & ~a_zero[aid] & not_impersonator,
                "strict": raw_sel & ~a_zero[aid] & (a_cls[aid] == TOKEN_CLASSES.index("registry"))}
    arms, links_of = {}, {}
    for name, sel in arms_sel.items():
        arms[name], links_of[name] = arm_output(trip, sel, n_nodes)
    literal_out, _ = arm_output(trip, base & a_literal[aid], n_nodes)
    # attribution of the forwarding records of raw's qualifying aggregations
    _, _, in_raw = aggregate(aid[raw_sel], trip["r"][raw_sel], trip["c"][raw_sel])
    idx = np.flatnonzero(raw_sel)[in_raw]
    rec_keys = {}
    for j in idx.tolist():
        k = (bytes(fwd["tx"][j]), int(fwd["li"][j]))
        rec_keys.setdefault(k, j)
    need = sorted({"0x" + k[0].hex() for k, j in rec_keys.items()
                   if not (a_cls[aid[j]] == 0 and not a_zero[aid[j]])})
    out["receipts_needed"] = len(need)
    out["receipts_needed_by_record_class"] = need_breakdown(rec_keys, aid, a_cls, a_zero)
    if len(need) > guard:
        out["stopped_by_receipt_guard"] = {"needed": len(need), "allowed": guard}
        return out
    receipts, rstats = receipts_fn(need)
    out["receipts"] = rstats
    kinds_of_link = defaultdict(list)
    kind_count, senders_of_forged = Counter(), defaultdict(Counter)
    for (txb, li), j in rec_keys.items():
        a = found[aid[j]]
        token = "0x" + a["key"][20:40].hex()
        value = "0x" + a["key"][40:72].hex()
        r_hex, c_hex = "0x" + bytes(fwd["r"][j]).hex(), "0x" + bytes(fwd["c"][j]).hex()
        rec = receipts.get("0x" + txb.hex())
        kind = forward_kind(r_hex, token, c_hex, li, value, a_cls[aid[j]] == 0,
                            rec["receipt"] if rec else None)
        kind_count[kind] += 1
        kinds_of_link[(int(trip["r"][j]), int(trip["c"][j]))].append(kind)
        if kind == STRANGER:
            senders_of_forged[(int(trip["r"][j]), int(trip["c"][j]))][rec["receipt"]["from"]] += 1
    lclass = {lk: link_class(ks) for lk, ks in kinds_of_link.items()}
    out["records_by_kind"] = {k: kind_count.get(k, 0) for k in KINDS}
    out["candidate_links_by_class"] = {c: sum(1 for v in lclass.values() if v == c)
                                       for c in LINK_CLASSES}
    pairs = list(zip(trip["r"].tolist(), trip["c"].tolist()))
    not_forged = np.fromiter((lclass.get(k) != FORGED for k in pairs), bool, count=len(aid))
    owner_ok = np.fromiter((lclass.get(k) == OWNER_CAUSED for k in pairs), bool, count=len(aid))
    arms["no_forged"], _ = arm_output(trip, raw_sel & not_forged, n_nodes)
    arms["owner_caused"], _ = arm_output(trip, raw_sel & owner_ok, n_nodes)
    comps = {"raw_vs_moderate": ("raw", "moderate"), "moderate_vs_strict": ("moderate", "strict"),
             "raw_vs_no_forged": ("raw", "no_forged"), "raw_vs_owner_caused": ("raw", "owner_caused")}
    out["comparisons"] = {k: sa.compare(arms[a], arms[b], n_nodes) for k, (a, b) in comps.items()}
    out["arms"] = {k: v["summary"] for k, v in arms.items()}
    out["literal_variant_raw"] = literal_out["summary"]
    lower, upper = out["comparisons"]["raw_vs_no_forged"], out["comparisons"]["raw_vs_owner_caused"]
    out["readings"] = {"E10_L_lower_bound": lower["reading"], "E10_L_upper_bound": upper["reading"],
                       "E10_L_verdict": sa.verdict(upper["reading"], lower["reading"]),
                       "E10_F_raw_vs_moderate": out["comparisons"]["raw_vs_moderate"]["reading"]}
    out["description_of_the_raw_output"] = describe_output(
        arms["raw"], lclass, kinds_of_link, trip, a_cls, raw_sel, nodes, status_fn,
        senders_of_forged)
    sels = dict(arms_sel, no_forged=raw_sel & not_forged, owner_caused=raw_sel & owner_ok)
    sp = special_description(trip, nodes, active, sels, comps, arms, n_nodes)
    sp["labels_that_change_without_them"] = sorted(
        k for k, v in sp["comparisons_without_them"].items()
        if v["reading"] != out["comparisons"][k]["reading"])
    out["addresses_below_0x10000"] = sp
    return out


SPECIAL_BYTES = 18          # an address below 0x10000 starts with 18 zero bytes


def special_mask(nodes: np.ndarray) -> np.ndarray:
    """Nodes (an (n, 20) uint8 array) whose address is below 0x10000: the zero address, the
    precompiles and the rollups' system ranges, which no key controls."""
    return (nodes[:, :SPECIAL_BYTES] == 0).all(axis=1) if len(nodes) else np.zeros(0, bool)


def special_description(trip: dict, nodes: np.ndarray, active: np.ndarray, sels: dict,
                        comps: dict, arms: dict, n_nodes: int) -> dict:
    """A description added on 2026-11-24, before the runs of this version and without a reading:
    the account lookup classes two precompiles of Arbitrum One as active EOAs, so they can be
    collectors here. Counts of what touches an address below 0x10000, and every comparison of
    record recomputed on the forwarding records that touch none (`sels`: the selection of each
    arm; `comps`: the comparisons; `arms`: the arms of record)."""
    special = special_mask(nodes)
    touch = (special[trip["r"]] | special[trip["c"]]) if len(trip["r"]) else np.zeros(0, bool)
    raw = arms["raw"]
    kept = np.stack([raw["ko"], raw["ks"]], 1) if len(raw["ko"]) else np.zeros((0, 2), np.int64)
    kept_touch = (special[kept[:, 0]] | special[kept[:, 1]]) if len(kept) else np.zeros(0, bool)
    ents = {int(raw["labels"][i]) for i in np.flatnonzero(special).tolist() if raw["labels"][i] >= 0}
    without = {name: arm_output(trip, sel & ~touch, n_nodes)[0] for name, sel in sels.items()}
    changes, cmp = [], {}
    for k, (a, b) in comps.items():
        c = sa.compare(without[a], without[b], n_nodes)
        cmp[k] = {"reading": c["reading"], "pairs_differing_share": c["pairs_differing_share"],
                  "addresses_differing_share": c["addresses_differing_share"],
                  "entities_differing_share": c["entities_differing_share"]}
    return {"collectors_classed_active": ["0x" + nodes[i].tobytes().hex()
                                          for i in np.flatnonzero(special & active).tolist()],
            "forward_records_touching": int(touch.sum()),
            "links_in_the_raw_output_touching": int(kept_touch.sum()),
            "entities_in_the_raw_output_holding_one": len(ents),
            "comparisons_without_them": cmp}


def describe_output(raw: dict, lclass: dict, kinds_of_link: dict, trip: dict, a_cls: np.ndarray,
                    raw_sel: np.ndarray, nodes: np.ndarray, status_fn, senders_of_forged) -> dict:
    """Descriptions without a reading (design section 3.5) for the links of raw's kept output."""
    kept = list(zip(raw["ko"].tolist(), raw["ks"].tolist()))
    registry_link = set()
    for j in np.flatnonzero(raw_sel).tolist():
        if a_cls[trip["aid"][j]] == 0:
            registry_link.add((int(trip["r"][j]), int(trip["c"][j])))
    by_class = Counter(lclass.get(k, "not_classified") for k in kept)
    recips = np.unique(np.array([k[0] for k in kept], np.int64)) if kept else np.zeros(0, np.int64)
    codes, _ = sa.kind_codes(nodes[recips], status_fn) if len(recips) else (np.zeros(0), {})
    not_active = set(recips[codes != sa.IS_ACTIVE].tolist()) if len(recips) else set()
    label = raw["labels"]
    ent_registry = defaultdict(bool)
    for k in kept:
        ent_registry[int(label[k[0]])] |= k in registry_link
    forged_kept = [k for k in kept if lclass.get(k) == FORGED]
    senders = Counter()
    for k in forged_kept:
        senders.update(senders_of_forged.get(k, {}))
    return {"links": len(kept), "links_by_class": dict(by_class),
            "links_with_a_registry_record": sum(1 for k in kept if k in registry_link),
            "links_whose_recipient_is_not_an_active_eoa": sum(1 for k in kept
                                                              if k[0] in not_active),
            "entities_resting_only_on_tokens_outside_the_registry":
                sum(1 for v in ent_registry.values() if not v),
            "forged_links": len(forged_kept),
            "forged_links_distinct_transaction_senders": len(senders),
            "forged_links_records_of_the_most_active_sender": max(senders.values()) if senders else 0}


def validate(result: dict, chain: str, pilot: bool) -> dict:
    checks = {}
    if not pilot:
        total = detection_total(chain)
        for p in ("pass1", "pass2", "pass3"):
            checks[f"{p}_rows_equal_detection_total"] = result["scan"][p]["nonempty_data"] == total
    if "stopped_by_receipt_guard" in result:
        checks["receipt_guard_not_reached"] = False
    else:
        arms = result["arms"]
        checks["record_sets_nested"] = (arms["strict"]["candidate_links"]
                                        <= arms["moderate"]["candidate_links"]
                                        <= arms["raw"]["candidate_links"])
        checks["attribution_arms_nested"] = (arms["owner_caused"]["candidate_links"]
                                             <= arms["no_forged"]["candidate_links"]
                                             <= arms["raw"]["candidate_links"])
        checks["link_classes_add_up"] = (sum(result["candidate_links_by_class"].values())
                                         == arms["raw"]["candidate_links"])
        checks["no_record_without_receipt"] = result["records_by_kind"][NO_RECEIPT] == 0
        checks["no_unresolved_collector"] = result["collectors"]["unresolved"] == 0
        checks["receipt_audit_checked_something"] = (
            result.get("receipt_audit", {}).get("checked", 0) > 0
            or result["receipts"]["transactions"] == 0)
    checks = {k: bool(v) for k, v in checks.items()}
    return {"ok": all(checks.values()), "checks": checks}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def loaded_code() -> dict:
    """SHA-256 of the file of every module of the repository this process has loaded (the virtual
    environment excluded), keyed by path relative to the repository."""
    out = {}
    for mod in list(sys.modules.values()):
        f = getattr(mod, "__file__", None)
        if not f:
            continue
        path = Path(f).resolve()
        try:
            rel = path.relative_to(REPO)
        except ValueError:
            continue
        if (rel.parts and rel.parts[0] == ".venv") or path.suffix != ".py":
            continue
        out[str(rel)] = sha256(path) if path.exists() else None
    return dict(sorted(out.items()))


def code_changed(start: dict, end: dict) -> list[str]:
    """Modules loaded at the start whose file differs (or is gone) at the end."""
    return sorted(k for k in start if end.get(k) != start[k])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("chain", choices=sorted(RECEIPT_GUARD))
    ap.add_argument("--last-chunks", type=int, default=None,
                    help="pilot on the newest N Transfer chunks (artefact named _PILOT)")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--analyse-workers", type=int, default=None,
                    help="processes for the pass-2 analysis (default: --workers); its largest "
                         "partitions need tens of GB each")
    ap.add_argument("--offline", action="store_true",
                    help="account kinds and receipts from the caches only")
    ap.add_argument("--of-record", action="store_true")
    ap.add_argument("--receipt-guard", type=int, default=None,
                    help="stop before the receipts if more are needed (default: the value of "
                         "design decision B5 for the chain; a different value is recorded in the "
                         "manifest)")
    a = ap.parse_args(argv)
    if a.of_record and a.last_chunks is not None:
        ap.error("a run of record covers the whole window")
    if a.receipt_guard is not None and a.receipt_guard < 0:
        ap.error("--receipt-guard must not be negative")
    guard = RECEIPT_GUARD[a.chain] if a.receipt_guard is None else a.receipt_guard
    chain_dir = REPO / "data" / "raw" / "hypersync" / a.chain
    logs, window, pilot = window_logs(chain_dir, a.last_chunks)
    scratch = SCRATCH / a.chain / "airdrop" / ("pilot" if pilot else "record")
    scratch.mkdir(parents=True, exist_ok=True)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    code_at_start = loaded_code()
    passes = run_passes(logs, scratch, a.workers, analyse_workers=a.analyse_workers)
    exch, labels = dr.load_exchange_addresses(a.chain, "dune")
    token_sets = ep.load_token_sets(a.chain, TOKEN_RESULTS)
    cache = ROOT / "data" / "receipts_airdrop" / f"{a.chain}.jsonl"
    endpoints = aa.RECEIPT_ENDPOINTS[a.chain]

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=a.offline)

    def receipts_fn(hashes):
        return fetch_receipts(hashes, endpoints, aa.receipt_call, cache, a.offline)

    result = analyse(a.chain, passes, status_fn, receipts_fn, exch, token_sets, guard)
    result = {"chain": a.chain, "experiment": "E10, airdrop multi-participation",
              "run_status": "of record" if a.of_record else "pilot" if pilot else "not of record",
              "window": {"blocks": window, "chunks": len(logs), "pilot": pilot},
              "parameters": {"min_recipients": MIN_RECIPIENTS,
                             "max_median_gap_seconds": MAX_MEDIAN_GAP_SECONDS,
                             "literal_median_blocks_below": LITERAL_MEDIAN_BLOCKS_BELOW,
                             "agg_min": AGG_MIN, "entity_cap": ENTITY_CAP},
              "labels": labels, "scan": passes["scan"], **result}
    if "receipts" in result and not a.offline and result["receipts"]["transactions"]:
        have = {h: v for h, v in aa.load_cache(cache).items()}
        result["receipt_audit"] = audit_receipts(have, endpoints, aa.receipt_call)
    elif "receipts" in result:
        result["receipt_audit"] = {"sampled": 0, "checked": 0, "not_checked": 0,
                                   "contradicted": 0, "note": "offline or nothing to ask"}
    result["validation"] = validate(result, a.chain, pilot)
    result["manifest"] = {"script_sha256": sha256(Path(__file__)), "design": str(DESIGN.name),
                          "design_sha256": sha256(DESIGN), "started_utc": started,
                          "ended_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          "workers": a.workers, "analyse_workers": a.analyse_workers or a.workers,
                          "receipt_guard": guard,
                          "receipt_guard_of_design_b5": RECEIPT_GUARD[a.chain],
                          "scratch_guard": "SHA-256 of every block written to a scratch file, "
                                           "checked when read back (scripts/scratch_guard.py)"}
    code_at_end = loaded_code()
    changed = code_changed(code_at_start, code_at_end)
    result["manifest"].update(loaded_code_sha256_at_start=code_at_start,
                              loaded_code_sha256_at_end=code_at_end,
                              loaded_code_changed_during_run=changed)
    if changed:
        print(f"WARNING: code of this run changed on disk during the run: {changed}", flush=True)
    name = f"airdrop_{a.chain}_w{window[0]}-{window[1]}"
    name += "_PILOT" if pilot else ""
    name += "" if result["validation"]["ok"] else "_VALIDATION_FAILED"
    path = ROOT / "results" / f"{name}.json"
    path.write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: {path.name}; readings {result.get('readings')}; "
          f"validation {result['validation']['ok']}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
