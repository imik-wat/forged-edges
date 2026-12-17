#!/usr/bin/env python3
"""Who sent the forged approvals? A description of the accounts behind the forged pairs.

Question
--------
`approval_attribution.py` finds candidate pairs of the self-authorization heuristic that exist
only because a stranger sent zero-value `transferFrom` calls naming the owner ("forged" pairs),
and some of them stay in the heuristic's output. This script describes the senders. It separates
three readings of such a pair:
  * the by-product of address poisoning (the transfer shows the owner "paying" a lookalike of an
    address the owner really paid before);
  * a pair of related accounts (owner and sender exchanged value directly), where the link may
    be true although the record is not the owner's;
  * neither.
It is a description. It has no reading and no verdict, and it changes no number of the run of
record. "Sender" below is the spender that the record names: the account the heuristic links to
the owner. For a plain externally owned account that is also the account that sent the
transaction; the artefact reports how many records were sent by their named spender.

Evidence, per forged record (all from the Transfer corpus on disk; no network)
-----------------------------------------------------------------------------
recipient    the recipient of the zero-value Transfer of the record's token out of the owner in
             the same block whose log index is next to the record's (index + 1 first, then
             index - 1): the transfer that the same `transferFrom` call made.
lookalike    the recipient is a lookalike of an address to which the owner had sent a positive
             amount of a registry token in an EARLIER block: a different address whose first k
             and last k hex characters are the same, k = 4 (the rule of `analysis/src/heuristic.py`,
             the group's published labelling seed). Reported for k = 3, 4, 5, 6 as well, and,
             separately, against the addresses that had PAID the owner. Two random addresses
             match at k with probability 16^(-2k); the number of comparisons made and the
             matches expected by chance are in the artefact.
self         the recipient is the sender itself.
gap          for a lookalike record at k = 4: blocks between the owner's most recent earlier
             payment to the imitated address and the record.
Per pair (owner, sender):
related      owner and sender exchanged a positive amount of a registry token directly, in
             either direction, at any block.

Classes, fixed on 2026-11-18 before the first run on real data (the first rule that applies)
--------------------------------------------------------------------------------------------
A pair is `poisoning` if at least one of its records has a lookalike recipient (k = 4, addresses
the owner paid); otherwise `related` if the pair is related; otherwise `other`.
A sender is `poisoning` if at least one of its pairs is; otherwise `related` if at least one of
its pairs is; otherwise `other`.
Senders, pairs and records are reported for all forged pairs, for those in the raw output of the
heuristic, and by whether the sender names more than ten owners among the candidate pairs.

Limits
------
* Native-currency transfers are not in the corpus, so an owner's counterparties and a relation
  through the native currency are unseen: `other` is not "not poisoning" and not "unrelated".
  Both `poisoning` and `related` are lower bounds.
* Registry tokens only (eight on Arbitrum). A lookalike of a counterparty in another token is
  not seen either.
* `related` says that two accounts exchanged value, not that one entity holds both.
* Topics whose upper twelve bytes are not zero are not matched (four rows of 3.2 billion on
  Arbitrum, by `edge_provenance`).

Inputs: the Approval window, the account-kind cache and the receipt cache exactly as
`approval_attribution.py` used them (offline: a missing kind raises, a missing receipt makes its
record `no_receipt` and the comparison with the artefact fails); the Transfer corpus
`data/raw/hypersync/<chain>`; the artefact of `approval_attribution.py` for the same window.
Output: `results/forged_senders_<chain>[_arbiscan]_w<from>-<to>.json`, `_VALIDATION_FAILED`
appended when the forged pairs rebuilt here differ from the artefact's or a count does not add
up. No address is written to the artefact.
Complexity: one pass over the Approval logs and one over the Transfer logs; memory in
proportion to the registry transfers of the owners and senders (a run stops above
`MAX_SELECTED_ROWS`).
Dependencies: numpy, pyarrow; `self_authorization.py`, `approval_attribution.py`,
`edge_provenance.py`, `deposit_reuse.py`, `account_status.py`; `analysis/src/heuristic.py`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import deposit_reuse as dr  # noqa: E402
import edge_provenance as ep  # noqa: E402
import self_authorization as sa  # noqa: E402

from src.heuristic import address_similarity  # noqa: E402

REPO = ep.REPO
DEFAULT_TRANSFERS = REPO / "data" / "raw" / "hypersync"
K_MAIN = 4                                # the published labelling seed (4 first, 4 last)
K_LEVELS = (3, 4, 5, 6)
BATCH_ROWS = 4_000_000                    # rows of the Transfer corpus held at once per worker
MAX_SELECTED_ROWS = 60_000_000            # stop if the selected transfers exceed this
TRANSFER_COLUMNS = ["block_number", "log_index", "address", "data", "topic1", "topic2"]
POISONING, RELATED, OTHER = "poisoning", "related", "other"
CLASSES = (POISONING, RELATED, OTHER)
GAP_QUANTILES = (0.1, 0.25, 0.5, 0.75, 0.9)
CLASS_RULE = {
    "pair": "poisoning if a record has a lookalike recipient (k = 4, addresses the owner paid "
            "earlier); else related if owner and sender exchanged a positive amount of a registry "
            "token directly; else other",
    "sender": "poisoning if one of its pairs is; else related if one of its pairs is; else other",
    "fixed": "2026-11-18, before the first run on real data",
    "note": "a description without a reading; poisoning and related are lower bounds because "
            "native-currency transfers are not in the corpus",
}


# ================================================================================================
# The forged records of the run of record, rebuilt with the functions of the attribution script
# ================================================================================================
def forged_records(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts: dict,
                   labels: str = "dune", workers: int = ep.DEFAULT_WORKERS,
                   limit_chunks: int | None = None, labels_dir: Path = dr.LABELS_DIR) -> dict:
    """The forged pairs and their records, by the rules and the code of `approval_attribution`.

    `status_fn(addresses) -> ({address: kind}, stats)`; `receipts`: {hash: {"receipt": ...}} as
    `approval_attribution.load_cache` returns it. Returns the window, the records (one dict per
    stranger_zero_transfer record of a forged pair: owner, spender, sender, token, block,
    log_index, kept, wide) and the counts that the artefact of the attribution also holds.
    `kept`: the pair passes both limits of ten on the candidate set (it is in the raw output);
    `wide`: its spender has more than ten owners among the candidate pairs.
    """
    exch, _ = dr.load_exchange_addresses(chain, labels, labels_dir)
    win, jobs, scan = sa.scan_window(chain, chain_dir, results_dir, workers, limit_chunks)
    cand = sa.candidates(chain, scan["keys"], scan["masks"], status_fn, exch)
    keys, masks, o_ids, s_ids, n_nodes = (cand["keys"], cand["masks"], cand["o_ids"],
                                          cand["s_ids"], cand["n_nodes"])
    need_idx = np.flatnonzero((masks & ep.A) == 0)
    sa._init(*ep.load_token_sets(chain, results_dir))
    rows = aa.collect_rows(jobs, keys[need_idx])
    aa.classify_rows(rows, receipts)
    by_pair: dict[int, set] = {}
    for r in rows:
        by_pair.setdefault(r["pair"], set()).add(r["class"])
    forged = {j for j, kinds in by_pair.items() if aa.pair_class(kinds) == aa.FORGED}
    outdeg = np.bincount(o_ids, minlength=n_nodes)
    indeg = np.bincount(s_ids, minlength=n_nodes)
    records = []
    for r in rows:
        if r["pair"] not in forged:
            continue
        i = int(need_idx[r["pair"]])
        wide = bool(indeg[s_ids[i]] > sa.DEGREE_CAP)
        records.append({"owner": r["owner"], "spender": r["spender"],
                        "sender": (r["sender"] or "").lower(),
                        "token": r["token"], "block": r["block"], "log_index": r["log_index"],
                        "kept": bool(not wide and outdeg[o_ids[i]] <= sa.DEGREE_CAP),
                        "wide": wide})
    pairs = {(r["owner"], r["spender"]) for r in records}
    return {"window": win["window"], "records": records,
            "counts": {"candidate_pairs": int(len(keys)), "forged_pairs": len(pairs),
                       "records": len(records),
                       "kept_in_raw": len({(r["owner"], r["spender"]) for r in records if r["kept"]}),
                       "distinct_spenders": len({r["spender"] for r in records}),
                       "distinct_owners": len({r["owner"] for r in records}),
                       "records_sent_by_the_named_spender":
                           sum(1 for r in records if r["sender"] == r["spender"])}}


# ================================================================================================
# The registry transfers of the owners and senders
# ================================================================================================
_T: dict = {}


def padded(addresses) -> list[str]:
    """Addresses as 32-byte topics: 0x, twenty-four zeros, the forty hex characters."""
    return ["0x" + "0" * 24 + a.lower()[2:] for a in addresses]


def _init_transfers(registry: list[str], from_topics: list[str], to_topics: list[str]) -> None:
    import pyarrow as pa
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)
    _T["registry"] = pa.array(registry, type=pa.string())
    _T["from"] = pa.array(from_topics, type=pa.string())
    _T["to"] = pa.array(to_topics, type=pa.string())


def scan_transfers(path: str, batch_rows: int = BATCH_ROWS):
    """The ERC-20-form transfers of registry tokens in one chunk whose sender is in the `from`
    set or whose recipient is in the `to` set. Returns (rows read, table with block, log_index,
    token, sender, recipient, zero). Address fields are lower-cased before matching, so the case
    of the corpus does not matter. Pure apart from reading the file."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    read, parts = 0, []
    for b in pq.ParquetFile(path).iter_batches(batch_size=batch_rows, columns=TRANSFER_COLUMNS):
        read += b.num_rows
        token = pc.utf8_lower(b.column("address"))
        t1, t2 = pc.utf8_lower(b.column("topic1")), pc.utf8_lower(b.column("topic2"))
        hit = pc.and_(pc.is_in(token, value_set=_T["registry"]),
                      pc.or_(pc.is_in(t1, value_set=_T["from"]), pc.is_in(t2, value_set=_T["to"])))
        hit = pc.and_(pc.fill_null(hit, False),
                      pc.fill_null(pc.equal(pc.utf8_length(b.column("data")), sa.ERC20_DATA_HEXLEN),
                                   False))
        if not pc.any(hit).as_py():
            continue
        parts.append(pa.table({
            "block": b.column("block_number").filter(hit),
            "log_index": b.column("log_index").filter(hit),
            "token": token.filter(hit),
            "sender": pc.utf8_slice_codeunits(t1.filter(hit), 26, 66),
            "recipient": pc.utf8_slice_codeunits(t2.filter(hit), 26, 66),
            "zero": pc.equal(b.column("data").filter(hit), sa.ZERO_DATA)}))
    empty = pa.table({"block": pa.array([], pa.uint64()), "log_index": pa.array([], pa.uint64()),
                      "token": pa.array([], pa.string()), "sender": pa.array([], pa.string()),
                      "recipient": pa.array([], pa.string()), "zero": pa.array([], pa.bool_())})
    return read, (pa.concat_tables(parts).combine_chunks() if parts else empty)


def transfer_chunks(transfer_dir: Path) -> list[str]:
    """`logs.parquet` of every completed chunk of a Transfer corpus. Raises when there is none or
    when the corpus is not marked complete."""
    d = Path(transfer_dir)
    if not (d / "_CHAIN_DONE").exists():
        raise FileNotFoundError(f"{d} is not a complete Transfer corpus (no _CHAIN_DONE)")
    out = sorted(str(c / "logs.parquet") for c in d.glob("chunk_*")
                 if (c / "_DONE").exists() and (c / "logs.parquet").exists())
    if not out:
        raise FileNotFoundError(f"no completed Transfer chunk under {d}")
    return out


def load_transfers(transfer_dir: Path, registry: list[str], owners: set, senders: set,
                   workers: int = ep.DEFAULT_WORKERS, max_rows: int = MAX_SELECTED_ROWS) -> dict:
    """Scan the Transfer corpus once and return its rows that leave an owner or a sender, or
    reach an owner, as columns (lists) plus the number of rows read. Raises RuntimeError above
    `max_rows` selected rows."""
    import pyarrow as pa

    paths = transfer_chunks(transfer_dir)
    args = (sorted(registry), padded(sorted(owners | senders)), padded(sorted(owners)))
    if workers > 1 and len(paths) > 1:
        with ProcessPoolExecutor(max_workers=min(workers, len(paths)),
                                 initializer=_init_transfers, initargs=args) as pool:
            parts = list(pool.map(scan_transfers, paths))
    else:
        _init_transfers(*args)
        parts = [scan_transfers(p) for p in paths]
    table = pa.concat_tables([p[1] for p in parts])
    if table.num_rows > max_rows:
        raise RuntimeError(f"{table.num_rows:,} transfers selected, more than {max_rows:,}; an "
                           f"owner or sender is far busier than expected, look before going on")
    cols = {name: table.column(name).to_pylist() for name in table.column_names}
    return {"rows_read": int(sum(p[0] for p in parts)), "chunks": len(paths),
            "selected": table.num_rows, **cols}


# ================================================================================================
# Pure description
# ================================================================================================
def build_indices(tr: dict, owners: set, senders: set, record_blocks: set) -> dict:
    """Lookups over the selected transfers. Addresses without 0x.
    zero_out[(block, token, owner)] -> [(log index, recipient)] for the blocks of the records;
    paid[owner] -> {recipient: sorted blocks of positive payments}; paid_by[owner] likewise for
    the senders of positive payments to the owner; direct -> {(from, to)} of positive transfers
    between an owner and a sender."""
    zero_out: dict = {}
    paid: dict = {}
    paid_by: dict = {}
    direct = set()
    for i in range(len(tr["block"])):
        s, r, z, blk = tr["sender"][i], tr["recipient"][i], tr["zero"][i], tr["block"][i]
        if z:
            if s in owners and blk in record_blocks:
                zero_out.setdefault((blk, tr["token"][i], s), []).append((tr["log_index"][i], r))
            continue
        if s in owners:
            paid.setdefault(s, {}).setdefault(r, []).append(blk)
        if r in owners:
            paid_by.setdefault(r, {}).setdefault(s, []).append(blk)
        if (s in owners and r in senders) or (s in senders and r in owners):
            direct.add((s, r))
    for book in (paid, paid_by):
        for per_owner in book.values():
            for blocks in per_owner.values():
                blocks.sort()
    return {"zero_out": zero_out, "paid": paid, "paid_by": paid_by, "direct": direct}


def recipient_of(record: dict, zero_out: dict) -> tuple[str | None, bool]:
    """(recipient of the zero-value transfer made beside the record, whether both neighbours
    qualify). The log after the record is preferred. None when neither neighbour is a zero-value
    transfer of the token out of the owner."""
    near = {li: to for li, to in zero_out.get((record["block"], record["token"],
                                               record["owner"][2:]), [])
            if abs(li - record["log_index"]) == 1}
    after, before = near.get(record["log_index"] + 1), near.get(record["log_index"] - 1)
    if after is not None:
        return after, before is not None
    return before, False


def best_match(recipient: str, book: dict, block: int) -> tuple[int, int | None, int]:
    """Against the addresses of `book` ({address: sorted blocks}) seen before `block`, other than
    the recipient itself: (largest k such that some address shares k first and k last characters
    with the recipient, the latest earlier block of the best such address, addresses compared).
    k is 0 when nothing was compared."""
    best_k, best_block, compared = 0, None, 0
    for other, blocks in book.items():
        if other == recipient or blocks[0] >= block:
            continue
        compared += 1
        sim = address_similarity(recipient, other)
        k = min(sim.prefix_len, sim.suffix_len)
        if k > best_k:
            earlier = [b for b in blocks if b < block]
            best_k, best_block = k, earlier[-1]
    return best_k, best_block, compared


def describe_record(record: dict, idx: dict) -> dict:
    """Evidence for one forged record (see the module docstring)."""
    owner = record["owner"][2:]
    recipient, both = recipient_of(record, idx["zero_out"])
    out = {"recipient_found": recipient is not None, "both_neighbours": both, "k_paid": 0,
           "k_paid_by": 0, "gap": None, "compared": 0, "self": False}
    if recipient is None:
        return out
    k, when, n = best_match(recipient, idx["paid"].get(owner, {}), record["block"])
    k_in, _, n_in = best_match(recipient, idx["paid_by"].get(owner, {}), record["block"])
    out.update({"k_paid": k, "k_paid_by": k_in, "compared": n + n_in,
                "gap": record["block"] - when if k >= K_MAIN else None,
                "self": recipient == record["spender"][2:]})
    return out


def quantiles(values: list, qs=GAP_QUANTILES) -> dict | None:
    """Quantiles of a list by the nearest-rank rule, None for an empty list."""
    if not values:
        return None
    v = sorted(values)
    return {str(q): v[min(len(v) - 1, int(q * len(v)))] for q in qs} | {"n": len(v),
                                                                        "min": v[0], "max": v[-1]}


def summarise(records: list[dict], evidence: list[dict], direct: set) -> dict:
    """Counts for one group of records: records, pairs and senders by class, and what the
    records show. `evidence[i]` belongs to `records[i]`."""
    pair_poison: dict = {}
    for r, e in zip(records, evidence):
        key = (r["owner"], r["spender"])
        pair_poison[key] = pair_poison.get(key, False) or e["k_paid"] >= K_MAIN
    pair_class = {}
    for (owner, sender), poison in pair_poison.items():
        o, s = owner[2:], sender[2:]
        related = (o, s) in direct or (s, o) in direct
        pair_class[(owner, sender)] = POISONING if poison else RELATED if related else OTHER
    by_sender: dict = {}
    for (owner, sender), c in pair_class.items():
        by_sender.setdefault(sender, []).append(c)
    sender_class = {s: POISONING if POISONING in cs else RELATED if RELATED in cs else OTHER
                    for s, cs in by_sender.items()}
    found = [e for e in evidence if e["recipient_found"]]
    return {
        "records": len(records), "pairs": len(pair_class), "senders": len(sender_class),
        "owners": len({r["owner"] for r in records}),
        "records_with_the_transfer_found_beside_them": len(found),
        "records_with_both_neighbours_qualifying": sum(1 for e in evidence if e["both_neighbours"]),
        "records_whose_recipient_is_the_sender": sum(1 for e in found if e["self"]),
        "records_with_a_lookalike_recipient_by_k":
            {str(k): sum(1 for e in found if e["k_paid"] >= k) for k in K_LEVELS},
        "records_with_a_lookalike_of_an_address_that_paid_the_owner_by_k":
            {str(k): sum(1 for e in found if e["k_paid_by"] >= k) for k in K_LEVELS},
        "records_with_either_by_k":
            {str(k): sum(1 for e in found if max(e["k_paid"], e["k_paid_by"]) >= k)
             for k in K_LEVELS},
        "address_comparisons": sum(e["compared"] for e in found),
        "matches_expected_by_chance_at_k4": sum(e["compared"] for e in found) * 16.0 ** (-2 * K_MAIN),
        "records_of_owners_with_no_earlier_payment_in_the_corpus":
            sum(1 for e in found if e["compared"] == 0),
        "gap_in_blocks_at_k4": quantiles([e["gap"] for e in found if e["gap"] is not None]),
        "pairs_by_class": {c: sum(1 for v in pair_class.values() if v == c) for c in CLASSES},
        "pairs_related": sum(1 for (o, s) in pair_class
                             if (o[2:], s[2:]) in direct or (s[2:], o[2:]) in direct),
        "senders_by_class": {c: sum(1 for v in sender_class.values() if v == c) for c in CLASSES},
        "senders_by_number_of_owners":
            dict(sorted(Counter(_bucket(len(cs)) for cs in by_sender.values()).items())),
        "pairs_by_class_of_their_sender":
            {c: sum(len(cs) for s, cs in by_sender.items() if sender_class[s] == c)
             for c in CLASSES},
    }


def _bucket(n: int) -> str:
    return "1" if n == 1 else "2-10" if n <= 10 else "11-100" if n <= 100 else "over 100"


def describe(records: list[dict], tr: dict) -> dict:
    """The whole description: every group of records by the same function."""
    owners = {r["owner"][2:] for r in records}
    senders = {r["spender"][2:] for r in records}
    idx = build_indices(tr, owners, senders, {r["block"] for r in records})
    evidence = [describe_record(r, idx) for r in records]

    def group(keep):
        sel = [i for i, r in enumerate(records) if keep(r)]
        return summarise([records[i] for i in sel], [evidence[i] for i in sel], idx["direct"])
    return {"all_forged_pairs": group(lambda r: True),
            "in_the_raw_output": group(lambda r: r["kept"]),
            "sender_within_the_limit": group(lambda r: not r["wide"]),
            "sender_over_the_limit": group(lambda r: r["wide"])}


# ================================================================================================
# Run
# ================================================================================================
def validate(result: dict, attribution: dict | None) -> dict:
    """The forged pairs rebuilt here must be those of the attribution artefact, and the groups
    must add up."""
    c, d = result["forged"], result["description"]
    checks = {
        "groups_add_up": d["sender_within_the_limit"]["records"] + d["sender_over_the_limit"]["records"]
        == d["all_forged_pairs"]["records"] == c["records"],
        "classes_add_up": all(sum(g["pairs_by_class"].values()) == g["pairs"]
                              and sum(g["senders_by_class"].values()) == g["senders"]
                              for g in d.values()),
        "kept_pairs_match": d["in_the_raw_output"]["pairs"] == c["kept_in_raw"],
    }
    if attribution is None:
        checks["same_forged_pairs_as_the_attribution_artefact"] = False
    else:
        f = attribution["forged_pairs"]
        checks["same_forged_pairs_as_the_attribution_artefact"] = (
            attribution["window"]["blocks"] == result["window"]
            and attribution["candidates"]["pairs"] == c["candidate_pairs"]
            and f["pairs"] == c["forged_pairs"] and f["records"] == c["records"]
            and f["kept_in_raw"] == c["kept_in_raw"]
            and f["distinct_spenders"] == c["distinct_spenders"]
            and f["distinct_owners"] == c["distinct_owners"])
    return {"ok": all(checks.values()), "checks": checks}


def manifest() -> dict:
    scripts = ["forged_senders.py", "approval_attribution.py", "self_authorization.py",
               "edge_provenance.py", "deposit_reuse.py", "account_status.py",
               "fetch_lookups_aws.py"]
    return {"scripts_sha256": {s: hashlib.sha256((HERE / s).read_bytes()).hexdigest()
                               for s in scripts},
            "heuristic_sha256": hashlib.sha256(
                (REPO / "analysis" / "src" / "heuristic.py").read_bytes()).hexdigest(),
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python": sys.version.split()[0], "numpy": np.__version__}


def run(chain: str, chain_dir: Path, transfer_dir: Path, results_dir: Path, status_fn,
        receipts: dict, labels: str = "dune", workers: int = ep.DEFAULT_WORKERS,
        limit_chunks: int | None = None, labels_dir: Path = dr.LABELS_DIR, log=print) -> dict:
    """Rebuild the forged records, read the transfers of their owners and senders, describe.
    Nothing is written by this function."""
    t0 = time.time()
    forged = forged_records(chain, chain_dir, results_dir, status_fn, receipts, labels, workers,
                            limit_chunks, labels_dir)
    records = forged["records"]
    log(f"{chain}: {forged['counts']['forged_pairs']:,} forged pairs, {len(records):,} records, "
        f"{time.time() - t0:.0f}s")
    registry, _, _ = ep.load_token_sets(chain, results_dir)
    tr = load_transfers(transfer_dir, registry, {r["owner"] for r in records},
                        {r["spender"] for r in records}, workers)
    log(f"{chain}: {tr['rows_read']:,} transfer rows read, {tr['selected']:,} selected, "
        f"{time.time() - t0:.0f}s")
    return {"chain": chain, "question": "who sent the forged approvals (a description)",
            "classes": CLASS_RULE, "k": {"main": K_MAIN, "levels": list(K_LEVELS)},
            "window": forged["window"], "labels": labels, "forged": forged["counts"],
            "transfers": {"rows_read": tr["rows_read"], "chunks": tr["chunks"],
                          "selected": tr["selected"], "registry_tokens": len(registry)},
            "description": describe(records, tr), "seconds": round(time.time() - t0, 1)}


def artefact_name(chain: str, labels: str, window: list, ok: bool) -> str:
    return aa.artefact_name(chain, labels, window, False, ok, stem="forged_senders")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--transfers-dir", default=str(DEFAULT_TRANSFERS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--cache-dir", default=str(HERE.parent / "data" / "receipts"))
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    a = ap.parse_args(argv)

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True)

    receipts = aa.load_cache(Path(a.cache_dir) / f"{a.chain}.jsonl")
    result = run(a.chain, Path(a.approvals_dir) / a.chain, Path(a.transfers_dir) / a.chain,
                 Path(a.results_dir), status_fn, receipts, a.labels, a.workers)
    src = Path(a.out_dir) / aa.artefact_name(a.chain, a.labels, result["window"], False, True)
    attribution = json.loads(src.read_text()) if src.exists() else None
    result["validation"] = validate(result, attribution)
    result["manifest"] = manifest()
    out = Path(a.out_dir) / artefact_name(a.chain, a.labels, result["window"],
                                          result["validation"]["ok"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    g = result["description"]["in_the_raw_output"]
    print(f"{a.chain} window {result['window']}: validation "
          f"{'ok' if result['validation']['ok'] else 'FAILED'}; in the raw output {g['pairs']:,} "
          f"forged pairs from {g['senders']:,} senders; senders by class {g['senders_by_class']}; "
          f"pairs by class {g['pairs_by_class']} -> {out}")
    return 0 if result["validation"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
