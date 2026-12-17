#!/usr/bin/env python3
"""Independent re-derivation of the run of record of the self-authorization heuristic and of the
attribution of its approvals (2026-11-18).

Purpose
-------
The run of record read "moves" where two pilots had read "barely". Before anyone relies on that,
its counts are derived again here by code that imports nothing from `papers/forged-edges/scripts`
and was written from the rules as the two script headers state them, not from their code.

What is shared with the scripts (inputs, taken as data)
------------------------------------------------------
* the Approval chunks under `data/raw/hypersync_approvals/<chain>`;
* the account kinds in `papers/forged-edges/data/account_status/<chain>.json`;
* the token registry (`analysis/src/registry.py`);
* the pinned exchange list (`data/labels/dune-spellbook/cex_evms_addresses.sql`, parsed here with
  its own expression);
* the cached receipts in `data/receipts/<chain>.jsonl`, which the attribution script reduced to
  (sender, transfers, approvals). Part 2 does not use them.
A defect in one of these inputs is NOT detected by this script.

Part 1 (offline): scan, candidate pairs, the two limits of ten, entities, record kinds, pair
classes, the three arms and the lower-bound comparison. Each count is compared with the artefact.
Part 2 (network, public chain data only): for every record behind a forged pair that stays in the
raw output, the RAW receipt is fetched from providers that did not serve the cache and the record
is checked from the raw logs: the transaction was sent by the named spender and not by the owner,
it carries the Approval log (token, owner, spender, value zero) at the recorded log index, it
moves a zero amount of that token out of the owner, and no positive amount.

Outputs: `verification/rederive_attribution_<chain>.json` (counts and agreement, no address) and,
outside the repository, the list of the forged pairs that stay in the output
(`/Volumes/Crucial X9/forged_edges_runs/<chain>/record_check/forged_kept_pairs.json`).
Failure modes: a missing input raises; exit status 1 if any count disagrees or any raw check
fails. Complexity: one pass over the logs; memory in proportion to the rows between two active
externally owned accounts.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
FE = HERE.parent
APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ZERO_WORD = "0x" + "0" * 64
LIMIT = 10
# Part 2 asks providers that did not fill the run of record's receipt cache. Arbitrum One as written
# on 2026-11-18. Base added on 2026-12-02: the cache of its run of record was filled by blastapi and
# tenderly; mainnet.base.org served 80 of 80 receipts singly in the probe of 2026-12-01 and
# base.drpc.org part of them (forged_edges_runs/base/endpoint_probe/probe_receipts_2026-12-01.txt).
# The first Base run of this script used the Arbitrum list and was served nothing.
RAW_ENDPOINTS = {"arbitrum-one": ["https://arbitrum.drpc.org", "https://arb1.arbitrum.io/rpc"],
                 "base": ["https://mainnet.base.org", "https://base.drpc.org"],
                 # Ethereum (E18): the receipt cache is built from the AWS dataset; these two
                 # served the same old and new receipts as a third endpoint on 2026-12-10
                 # (forged_edges_runs/eth_aws/endpoint_probe/probe_lookups_2026-12-10.txt)
                 "eth": ["https://api.zan.top/eth-mainnet", "https://ethereum-rpc.publicnode.com"]}
SCRATCH = Path("/Volumes/Crucial X9/forged_edges_runs")
# Chains whose registry is a file of this tree (E18, Ethereum: the nine-token registry of the
# group's earlier study, copied unchanged; `config/tokens_eth.SOURCE.json`). Restated here, not
# imported, so that this script shares no code with the pipeline.
REGISTRY_CONFIG = {"eth": Path(__file__).resolve().parents[1] / "config" / "tokens_eth.json"}
OWNER_EVIDENCE = {"registry_positive", "owner_sent", "allowance_spent"}

_ACTIVE = None


# --------------------------------------------------------------------------------------------
# Part 1: offline
# --------------------------------------------------------------------------------------------
def _init(active: list[str]) -> None:
    import pyarrow as pa
    global _ACTIVE
    pa.set_cpu_count(1)
    pa.set_io_thread_count(1)
    _ACTIVE = pa.array(active, type=pa.string())


def scan(path: str):
    """Rows of one chunk whose owner and spender are both active externally owned accounts.
    Returns (rows, rows of ERC-20 form, rows with a topic that is not 32 bytes, table)."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    t = pq.read_table(path, columns=["address", "data", "topic1", "topic2", "transaction_hash",
                                     "block_number", "log_index"])
    n = t.num_rows
    form = pc.and_(pc.equal(pc.utf8_length(t["data"]), 66),
                   pc.and_(pc.is_valid(t["topic1"]), pc.is_valid(t["topic2"])))
    t = t.filter(form)
    m = t.num_rows
    odd = m - (pc.sum(pc.and_(pc.equal(pc.utf8_length(t["topic1"]), 66),
                              pc.equal(pc.utf8_length(t["topic2"]), 66))).as_py() or 0)
    owner = pc.utf8_lower(pc.utf8_slice_codeunits(t["topic1"], 26, 66))
    spender = pc.utf8_lower(pc.utf8_slice_codeunits(t["topic2"], 26, 66))
    keep = pc.and_(pc.and_(pc.is_in(spender, value_set=_ACTIVE), pc.is_in(owner, value_set=_ACTIVE)),
                   pc.not_equal(owner, spender))
    out = pa.table({
        "owner": owner.filter(keep), "spender": spender.filter(keep),
        "token": pc.utf8_lower(t["address"]).filter(keep),
        "zero": pc.equal(t["data"], ZERO_WORD).filter(keep),
        "tx": pc.utf8_lower(t["transaction_hash"]).filter(keep),
        "li": t["log_index"].filter(keep)}).combine_chunks()
    return n, m, odd, out


def entities(pairs) -> set:
    """Connected components of the pairs, as a set of frozensets of addresses."""
    parent: dict = {}

    def find(x):
        parent.setdefault(x, x)
        root = x
        while parent[root] != root:
            root = parent[root]
        while parent[x] != root:
            parent[x], x = root, parent[x]
        return root
    for o, s in pairs:
        ro, rs = find(o), find(s)
        if ro != rs:
            parent[ro] = rs
    groups: dict = {}
    for x in parent:
        groups.setdefault(find(x), set()).add(x)
    return {frozenset(g) for g in groups.values()}


def arm(pairs: set) -> dict:
    """The heuristic on a set of candidate pairs: both limits counted once on that set."""
    per_spender, per_owner = Counter(s for _, s in pairs), Counter(o for o, _ in pairs)
    kept = {(o, s) for o, s in pairs if per_spender[s] <= LIMIT and per_owner[o] <= LIMIT}
    ents = entities(kept)
    return {"candidates": len(pairs), "kept": kept, "entities": ents,
            "addresses": {a for p in kept for a in p},
            "spenders_over_limit": sum(1 for v in per_spender.values() if v > LIMIT),
            "owners_over_limit": sum(1 for v in per_owner.values() if v > LIMIT)}


def shares(a: dict, b: dict) -> dict:
    """The three statistics of the reading, first arm against second."""
    pu, au = a["kept"] | b["kept"], a["addresses"] | b["addresses"]
    ident = len(a["entities"] & b["entities"])
    ea, eb = len(a["entities"]), len(b["entities"])
    return {"pairs_only_in_first": len(a["kept"] - b["kept"]),
            "pairs_only_in_second": len(b["kept"] - a["kept"]),
            "pairs_differing_share": len(a["kept"] ^ b["kept"]) / len(pu),
            "addresses_differing_share": len(a["addresses"] ^ b["addresses"]) / len(au),
            "entities_identical": ident,
            "entities_differing_share": (ea + eb - 2 * ident) / (ea + eb - ident)}


def record_kind(owner: str, registry: bool, zero: bool, li: int, token: str, receipt) -> str:
    """Evidence kind of one Approval record, from the rule text of the attribution script."""
    if registry and not zero:
        return "registry_positive"
    if receipt is None:
        return "no_receipt"
    if receipt["from"].lower()[2:] == owner:
        return "owner_sent"
    if not registry:
        return "emitter_controlled"
    moved = [(int(i), bool(pos)) for i, tok, snd, pos in receipt["transfers"]
             if tok.lower() == token and snd.lower()[2:] == owner]
    if any(pos and abs(i - li) == 1 for i, pos in moved):
        return "allowance_spent"
    if moved and not any(pos for _, pos in moved):
        return "stranger_zero_transfer"
    return "unexplained"


def pair_class(kinds: list[str]) -> str:
    if any(k in OWNER_EVIDENCE for k in kinds):
        return "owner_caused"
    if "no_receipt" in kinds:
        return "incomplete"
    if all(k == "stranger_zero_transfer" for k in kinds):
        return "forged"
    return "unresolved"


def part1(chain: str, workers: int) -> dict:
    import pyarrow as pa

    sys.path.insert(0, str(REPO / "analysis"))
    from src.registry import load_token_registry

    registry = {"0x" + a.lower().removeprefix("0x")
                for a in load_token_registry(chain, REGISTRY_CONFIG.get(chain)).legit_addresses}
    status = json.loads((FE / "data" / "account_status" / f"{chain}.json").read_text())["status"]
    active = sorted(a.lower()[2:] for a, k in status.items() if k == "a")
    sql = (FE / "data" / "labels" / "dune-spellbook" / "cex_evms_addresses.sql").read_text()
    exchanges = {a.lower()[2:] for a in re.findall(r"\(\s*(0x[0-9a-fA-F]{40})\s*,", sql)}
    chunks = sorted(p for p in (REPO / "data" / "raw" / "hypersync_approvals" / chain).glob("chunk_*")
                    if (p / "_DONE").exists() and (p / "logs.parquet").exists())
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=workers, initializer=_init, initargs=(active,)) as pool:
        parts = list(pool.map(scan, [str(c / "logs.parquet") for c in chunks]))
    rows, form, odd = (sum(p[i] for p in parts) for i in range(3))
    table = pa.concat_tables([p[3] for p in parts]).combine_chunks()
    col = {name: table.column(name).to_pylist() for name in table.column_names}
    n = table.num_rows
    print(f"scanned {rows:,} rows in {len(chunks)} chunks, {n:,} between two active EOAs, "
          f"{time.time() - t0:.0f}s", flush=True)

    positive: dict = {}
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        hit = col["token"][i] in registry and not col["zero"][i]
        positive[key] = positive.get(key, False) or hit
    both_active = len(positive)
    cand = {p for p in positive if p[1] not in exchanges}
    without = {p for p in cand if not positive[p]}

    receipts = {}
    with open(FE / "data" / "receipts" / f"{chain}.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                d = json.loads(line)
                receipts[d["tx"].lower()] = d["receipt"]
    kinds: dict = {p: [] for p in without}
    records: dict = {p: [] for p in without}
    by_kind: Counter = Counter()
    txs = set()
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        if key not in kinds:
            continue
        token, zero, tx, li = col["token"][i], col["zero"][i], col["tx"][i], int(col["li"][i])
        txs.add(tx)
        k = record_kind(key[0], token in registry, zero, li, token, receipts.get(tx))
        by_kind[k] += 1
        kinds[key].append(k)
        records[key].append((tx, li, token))
    classes = {p: pair_class(ks) for p, ks in kinds.items()}
    by_class = Counter(classes.values())
    forged = {p for p, c in classes.items() if c == "forged"}
    owner_caused = (cand - without) | {p for p, c in classes.items() if c == "owner_caused"}

    raw, no_forged, oc = arm(cand), arm(cand - forged), arm(owner_caused)
    forged_kept = forged & raw["kept"]
    per_spender = Counter(s for _, s in cand)
    touched = [e for e in raw["entities"] if any(o in e and s in e for o, s in forged_kept)]
    only_forged = [e for e in touched
                   if all((o, s) in forged_kept for o, s in raw["kept"] if o in e)]
    spenders_kept = Counter(s for _, s in forged_kept)
    return {
        "inputs": {"registry_tokens": len(registry), "active_eoas_in_cache": len(active),
                   "exchange_addresses": len(exchanges), "chunks": len(chunks),
                   "cached_receipts": len(receipts)},
        "counts": {
            "rows": rows, "erc20_form": form, "rows_with_a_topic_not_32_bytes": odd,
            "pairs_between_active_eoas": both_active,
            "exchange_spender_removed": both_active - len(cand),
            "candidate_pairs": len(cand),
            "candidate_addresses": len({a for p in cand for a in p}),
            "with_a_positive_registry_record": len(cand) - len(without),
            "without": len(without), "records": sum(by_kind.values()), "transactions": len(txs),
            "records_by_kind": dict(by_kind), "pairs_by_class": dict(by_class),
            "raw": {k: (len(v) if isinstance(v, set) else v) for k, v in raw.items()},
            "no_forged": {k: (len(v) if isinstance(v, set) else v) for k, v in no_forged.items()},
            "owner_caused": {k: (len(v) if isinstance(v, set) else v) for k, v in oc.items()},
            "raw_vs_no_forged": shares(raw, no_forged),
            "raw_vs_owner_caused": shares(raw, oc),
            "forged_pairs": len(forged), "forged_pairs_kept_in_raw": len(forged_kept),
            "forged_distinct_spenders": len({s for _, s in forged}),
            "forged_distinct_owners": len({o for o, _ in forged}),
            "most_owners_named_by_one_forged_spender": max(Counter(s for _, s in forged).values()),
        },
        "description_of_the_forged_pairs_in_the_output": {
            "pairs": len(forged_kept), "distinct_spenders": len(spenders_kept),
            "distinct_owners": len({o for o, _ in forged_kept}),
            "spenders_by_number_of_forged_owners_kept":
                dict(sorted(Counter(spenders_kept.values()).items())),
            "spenders_whose_every_candidate_pair_is_forged":
                sum(1 for s in spenders_kept
                    if per_spender[s] == sum(1 for o, x in forged if x == s)),
            "raw_entities_containing_a_forged_pair": len(touched),
            "of_which_made_of_forged_pairs_only": len(only_forged),
            "addresses_in_entities_made_of_forged_pairs_only": sum(len(e) for e in only_forged),
            "largest_entity_made_of_forged_pairs_only": max((len(e) for e in only_forged), default=0),
            "entities_made_of_forged_pairs_only_with_two_or_more_owners":
                sum(1 for e in only_forged if len(e) > 2),
        },
        "_forged_kept": sorted(forged_kept), "_records": {p: records[p] for p in forged_kept},
    }


# --------------------------------------------------------------------------------------------
# Part 2: raw receipts from other providers
# --------------------------------------------------------------------------------------------
def raw_receipt(tx: str, endpoints: list[str], tries: int = 3):
    """(receipt, endpoint) from the first endpoint that returns the receipt of `tx`; (None, None)
    when none does."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt",
                       "params": [tx]}).encode()
    for url in endpoints:
        for attempt in range(tries):
            try:
                req = urllib.request.Request(url, data=body, headers={
                    "Content-Type": "application/json", "User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=40) as r:
                    rec = json.loads(r.read()).get("result")
                if isinstance(rec, dict) and rec.get("transactionHash", "").lower() == tx:
                    return rec, url
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                pass
            time.sleep(1.0 * (attempt + 1))
    return None, None


def check_record(rec: dict, owner: str, spender: str, token: str, li: int) -> dict:
    """The four conditions of a forged record, from the raw logs of its receipt."""
    def word_addr(topic):
        return topic.lower()[26:]
    approval = transfer_zero = transfer_positive = False
    for log in rec.get("logs", []):
        if log["address"].lower() != token or len(log["topics"]) < 3:
            continue
        t0, a, b = log["topics"][0].lower(), word_addr(log["topics"][1]), word_addr(log["topics"][2])
        value = int(log["data"], 16) if len(log["data"]) == 66 else None
        if t0 == APPROVAL and int(log["logIndex"], 16) == li and a == owner and b == spender \
                and value == 0:
            approval = True
        if t0 == TRANSFER and a == owner and value is not None:
            if value == 0:
                transfer_zero = True
            else:
                transfer_positive = True
    sender = rec["from"].lower()[2:]
    return {"sent_by_the_spender": sender == spender, "not_sent_by_the_owner": sender != owner,
            "approval_log_present": approval, "zero_transfer_out_of_the_owner": transfer_zero,
            "no_positive_transfer_out_of_the_owner": not transfer_positive,
            "called_the_token_directly": (rec.get("to") or "").lower() == token,
            "status_ok": rec.get("status") == "0x1"}


def part2(forged_kept: list, records: dict, endpoints: list[str], pause: float = 0.12) -> dict:
    need = sorted({tx for p in forged_kept for tx, _, _ in records[p]})
    got, served = {}, Counter()
    for i, tx in enumerate(need):
        rec, url = raw_receipt(tx, endpoints)
        if rec is not None:
            got[tx] = rec
            served[url] += 1
        time.sleep(pause)
        if (i + 1) % 200 == 0:
            print(f"raw receipts: {len(got):,} of {i + 1:,} asked ({len(need):,} needed)", flush=True)
    tally: Counter = Counter()
    n = failed = pairs_ok = 0
    for p in forged_kept:
        ok_pair = True
        for tx, li, token in records[p]:
            n += 1
            if tx not in got:
                tally["receipt_not_served"] += 1
                ok_pair = False
                continue
            c = check_record(got[tx], p[0], p[1], token, li)
            for k, v in c.items():
                tally[k] += bool(v)
            core = all(c[k] for k in ("sent_by_the_spender", "not_sent_by_the_owner",
                                      "approval_log_present", "zero_transfer_out_of_the_owner",
                                      "no_positive_transfer_out_of_the_owner"))
            failed += not core
            ok_pair = ok_pair and core
        pairs_ok += ok_pair
    return {"endpoints": list(endpoints), "transactions_needed": len(need), "receipts_served": len(got),
            "served_by": dict(served), "records_checked": n, "records_failing_a_condition": failed,
            "conditions_met": dict(tally), "pairs": len(forged_kept),
            "pairs_with_every_record_confirmed": pairs_ok}


# --------------------------------------------------------------------------------------------
def compare(mine: dict, sa: dict, aa: dict) -> dict:
    """(name, this script, artefact, equal) for every count both sides hold."""
    c = mine["counts"]
    rows = [
        ("rows", c["rows"], sa["scan"]["rows"]),
        ("erc20_form", c["erc20_form"], sa["scan"]["erc20_form"]),
        ("pairs_between_active_eoas", c["pairs_between_active_eoas"], sa["funnel"]["both_active_eoa"]),
        ("exchange_spender_removed", c["exchange_spender_removed"],
         sa["funnel"]["exchange_spender_removed"]),
        ("candidate_pairs", c["candidate_pairs"], sa["funnel"]["candidate_pairs"]),
        ("candidate_addresses", c["candidate_addresses"], sa["funnel"]["candidate_addresses"]),
        ("with_a_positive_registry_record", c["with_a_positive_registry_record"],
         aa["candidates"]["with_a_positive_registry_record"]),
        ("without", c["without"], aa["candidates"]["without"]),
        ("records", c["records"], aa["records"]["rows"]),
        ("transactions", c["transactions"], aa["receipts"]["transactions"]),
        ("forged_pairs", c["forged_pairs"], aa["forged_pairs"]["pairs"]),
        ("forged_pairs_kept_in_raw", c["forged_pairs_kept_in_raw"], aa["forged_pairs"]["kept_in_raw"]),
        ("forged_distinct_spenders", c["forged_distinct_spenders"],
         aa["forged_pairs"]["distinct_spenders"]),
        ("forged_distinct_owners", c["forged_distinct_owners"], aa["forged_pairs"]["distinct_owners"]),
        ("most_owners_named_by_one_forged_spender", c["most_owners_named_by_one_forged_spender"],
         aa["forged_pairs"]["most_owners_named_by_one_spender"]),
    ]
    for kind, v in aa["records"]["by_class"].items():
        rows.append((f"records.{kind}", c["records_by_kind"].get(kind, 0), v))
    for cls, v in aa["pairs_without_a_positive_registry_record"].items():
        rows.append((f"pairs.{cls}", c["pairs_by_class"].get(cls, 0), v))
    for name in ("raw", "no_forged", "owner_caused"):
        a = aa["arms"][name]
        for mk, ak in (("candidates", "pairs_between_active_eoas"), ("kept", "pairs_kept"),
                       ("addresses", "addresses"), ("entities", "entities"),
                       ("spenders_over_limit", "spenders_over_limit"),
                       ("owners_over_limit", "owners_over_limit")):
            rows.append((f"{name}.{mk}", c[name][mk], a[ak]))
    for name in ("raw_vs_no_forged", "raw_vs_owner_caused"):
        for k in ("pairs_only_in_first", "pairs_only_in_second", "entities_identical"):
            rows.append((f"{name}.{k}", c[name][k], aa["comparisons"][name][k]))
        for k in ("pairs_differing_share", "addresses_differing_share", "entities_differing_share"):
            rows.append((f"{name}.{k}", round(c[name][k], 12),
                         round(aa["comparisons"][name][k], 12)))
    table = [{"count": n, "rederived": m, "artefact": a, "equal": m == a} for n, m, a in rows]
    return {"compared": len(table), "equal": sum(r["equal"] for r in table),
            "differing": [r for r in table if not r["equal"]], "table": table}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--window", default="w0-491701806")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--no-network", action="store_true", help="part 1 only")
    a = ap.parse_args(argv)
    if not a.no_network and a.chain not in RAW_ENDPOINTS:
        raise SystemExit(f"no raw-receipt endpoints for {a.chain}; add them to RAW_ENDPOINTS or "
                         "pass --no-network")
    res = FE / "results"
    sa = json.loads((res / f"self_authorization_{a.chain}_{a.window}.json").read_text())
    aa = json.loads((res / f"approval_attribution_{a.chain}_{a.window}.json").read_text())
    mine = part1(a.chain, a.workers)
    forged_kept, records = mine.pop("_forged_kept"), mine.pop("_records")
    out = {"what": "independent re-derivation of the run of record; see the script header",
           "artefacts": {"self_authorization": sa["manifest"]["generated_utc"],
                         "approval_attribution": aa["manifest"]["generated_utc"]},
           **mine, "agreement": compare(mine, sa, aa)}
    print(f"agreement: {out['agreement']['equal']} of {out['agreement']['compared']} counts equal",
          flush=True)
    private = SCRATCH / a.chain / "record_check"
    private.mkdir(parents=True, exist_ok=True)
    (private / "forged_kept_pairs.json").write_text(json.dumps(
        [{"owner": "0x" + o, "spender": "0x" + s,
          "records": [{"tx": tx, "log_index": li, "token": tok} for tx, li, tok in records[(o, s)]]}
         for o, s in forged_kept], indent=1) + "\n")
    if not a.no_network:
        out["raw_receipt_check"] = part2(forged_kept, records, RAW_ENDPOINTS[a.chain])
    out["generated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (HERE / f"rederive_attribution_{a.chain}.json").write_text(json.dumps(out, indent=1) + "\n")
    bad = bool(out["agreement"]["differing"])
    if "raw_receipt_check" in out:
        r = out["raw_receipt_check"]
        bad = bad or r["records_failing_a_condition"] > 0 or r["receipts_served"] < r["transactions_needed"]
        print(f"raw receipts: {r['receipts_served']} of {r['transactions_needed']} served; "
              f"{r['records_checked'] - r['records_failing_a_condition']} of {r['records_checked']} "
              f"records confirmed; {r['pairs_with_every_record_confirmed']} of {r['pairs']} pairs",
              flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
