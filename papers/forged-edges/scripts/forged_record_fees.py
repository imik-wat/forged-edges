#!/usr/bin/env python3
"""What did a forged approval cost? Fees of the transactions behind the forged pairs (E7, part 2).

Question
--------
`approval_attribution.py` finds candidate pairs of the self-authorization heuristic that exist
only because a stranger's zero-value `transferFrom` made a token emit an Approval naming the owner
("forged" pairs). This script reads the fees of the transactions that carry those records and
states the cost of one record. Design: `docs/EXPERIMENT_INJECTION.md`, section 4 (fixed
2026-11-19, before this script was written).

Populations
-----------
in_the_output  (primary)   the transactions that carry a record of a forged pair in the raw
                           output of the heuristic (the pair passes both limits of ten)
all_forged     (secondary) the transactions that carry a record of any forged pair
A record is a `stranger_zero_transfer` Approval of a forged pair, rebuilt here with the functions
and caches of `approval_attribution.py`; the counts must equal that script's artefact.

Fee and cost of a record
------------------------
fee (wei), by chain rule:
  arbitrum  gasUsed x effectiveGasPrice. The L1 part is inside gasUsed; its share
            gasUsedForL1 / gasUsed is reported.
  op_stack  gasUsed x effectiveGasPrice + l1Fee. A receipt with a non-zero operator-fee field
            raises: that fee component is not modelled here. Optimism before Bedrock (block
            below LEGACY_BEFORE): the receipt has no effectiveGasPrice and no type, and the gas
            price is the transaction's gasPrice (eth_getTransactionByHash, confirmed like a
            receipt); design section 8, entry of 2026-12-03.
  Any other chain raises.
fee of a record = fee of its transaction / number of records of the population in it.
Day = UTC date of the block timestamp. USD = fee in ETH x daily close of the pinned Coinbase
ETH-USD series (`PRICE_DIR`, sha256 checked against its manifest);
the Binance ETHUSDT series is the cross-check and its deviation on the days used is reported.
A day outside the series raises.

Checks
------
Every receipt, every block timestamp and every gas price taken from a transaction is asked from
every endpoint of the chain; a value is
accepted only when at least two endpoints returned it and none returned another (a difference
raises). A receipt must carry the hash asked for and status 1, contain each record of the
population (log index, token, owner, spender, zero value) and have the record's spender as its
sender. A run of record also needs the artefact of `approval_attribution.py` for the same window
and must reproduce its counts.

Reporting
---------
A description without a reading. Per population: transactions, records, records per
transaction, gas used, L1 share, fee per transaction and per record in ETH and USD (count,
minimum, quantiles 0.1 / 0.25 / 0.5 / 0.75 / 0.9 by linear interpolation, maximum, mean, sum),
over all, by calendar year and by calendar quarter. The periods were fixed after an exploratory
look at these fees on 2026-11-19 that is not of record; the artefact says so. The observed
transactions were built for address poisoning and use much gas, so their fees say what such a
record has cost, not what it must cost.

Inputs: the Approval window, the account-kind cache and the receipt cache exactly as
`approval_attribution.py` used them (offline); public endpoints for full receipts and blocks,
cached in `data/fee_receipts/<chain>.jsonl` (one observation per item and endpoint).
Outputs: `results/forged_record_fees_<chain>[_arbiscan]_w<from>-<to>[_PILOT].json` (counts and
distributions only, no address or hash), with `_VALIDATION_FAILED` appended when a check fails;
the per-transaction table beside the runs on the external drive (`--table-dir`).
Failure modes (all loud): rebuilt counts differ from the attribution artefact (validation);
endpoints disagree (RuntimeError); a receipt lacks its record or a field, or lacks
effectiveGasPrice outside the legacy period of its chain (ValueError); unknown
chain or fee component (ValueError, NotImplementedError); price file hash or day missing
(ValueError).
Complexity: the scans of `approval_attribution.py`, then one receipt per transaction and one
header per block, per endpoint.
Dependencies: numpy, pyarrow; `approval_attribution.py`, `self_authorization.py`,
`account_status.py`; `analysis/src/token_meta.py` for the RPC call.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402

sa, ep, dr = aa.sa, aa.ep, aa.dr
REPO = aa.REPO
WEI_PER_ETH = 10 ** 18
FEE_RULES = {"arbitrum-one": "arbitrum", "optimism": "op_stack"}
OPERATOR_FEE_FIELDS = ("operatorFeeScalar", "operatorFeeConstant")
# First Bedrock block of Optimism: answered with a base fee and no transaction, and the receipts
# of the blocks before it carry no effectiveGasPrice (checked on the endpoints on 2026-12-03).
LEGACY_BEFORE = {"optimism": 105_235_063}
PRIMARY, SECONDARY = "in_the_output", "all_forged"
POPULATIONS = (PRIMARY, SECONDARY)
QUANTILES = (0.1, 0.25, 0.5, 0.75, 0.9)
MIN_SOURCES = 2
PASSES = 3
PRICE_DIR = REPO / "papers" / "forged-edges" / "data" / "prices"
PRICE_FILES = {"primary": "coinbase_eth_usd_daily.csv", "cross_check": "binance_eth_usdt_daily.csv"}
DEFAULT_TABLE_ROOT = Path("/Volumes/Crucial X9/forged_edges_runs")
PERIOD_NOTE = ("calendar years and quarters, fixed in docs/EXPERIMENT_INJECTION.md after an "
               "exploratory look at these fees on 2026-11-19 that is not of record")


# ================================================================================================
# The forged records, rebuilt with the functions of the attribution script
# ================================================================================================
def forged_records(chain: str, chain_dir: Path, results_dir: Path, status_fn, receipts: dict,
                   labels: str = "dune", workers: int = ep.DEFAULT_WORKERS,
                   limit_chunks: int | None = None, labels_dir: Path = dr.LABELS_DIR) -> dict:
    """Every stranger_zero_transfer record of a forged pair, with its transaction.

    `receipts`: {hash: {"receipt": reduced receipt}} as `approval_attribution.load_cache` gives.
    Returns the window, the records (owner, spender, sender, token, tx, block, log_index, kept)
    and the counts that the attribution artefact also holds. `kept`: the pair passes both limits
    of ten on the candidate set, so it is in the raw output.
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
        kept = bool(indeg[s_ids[i]] <= sa.DEGREE_CAP and outdeg[o_ids[i]] <= sa.DEGREE_CAP)
        records.append({"owner": r["owner"], "spender": r["spender"],
                        "sender": (r["sender"] or "").lower(), "token": r["token"],
                        "tx": r["tx"], "block": r["block"], "log_index": r["log_index"],
                        "kept": kept})
    pairs = {(r["owner"], r["spender"]) for r in records}
    return {"window": win["window"], "records": records,
            "counts": {"candidate_pairs": int(len(keys)), "forged_pairs": len(pairs),
                       "records": len(records),
                       "kept_in_raw": len({(r["owner"], r["spender"]) for r in records
                                           if r["kept"]}),
                       "distinct_transaction_senders": len({r["sender"] for r in records}),
                       "records_sent_by_the_named_spender":
                           sum(1 for r in records if r["sender"] == r["spender"])}}


def population_counts(records: list[dict]) -> dict[str, dict[str, int]]:
    """{population: {tx: records of that population in it}}."""
    out = {p: {} for p in POPULATIONS}
    for r in records:
        out[SECONDARY][r["tx"]] = out[SECONDARY].get(r["tx"], 0) + 1
        if r["kept"]:
            out[PRIMARY][r["tx"]] = out[PRIMARY].get(r["tx"], 0) + 1
    return out


# ================================================================================================
# Receipts, blocks and fees
# ================================================================================================
def _int(value, name: str) -> int:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(f"receipt field {name} is not a hex quantity: {value!r}")
    return int(value, 16)


def parse_receipt(rec: dict) -> dict:
    """The fields this script needs from a node's receipt, plus the reduced receipt of
    `approval_attribution` for the record check. Raises ValueError on a missing or malformed
    field. Optional fields (gasUsedForL1, l1Fee, operator-fee fields) are None when absent.
    A receipt of the legacy shape (no effectiveGasPrice, no type, an l1Fee) gets gas_price None;
    `run` accepts it only inside the legacy period of its chain and takes the price from the
    transaction. Any other receipt without effectiveGasPrice raises."""
    legacy = ("effectiveGasPrice" not in rec and "type" not in rec
              and rec.get("l1Fee") is not None)
    try:
        out = {"tx": str(rec["transactionHash"]).lower(), "from": str(rec["from"]).lower(),
               "status": _int(rec["status"], "status"),
               "block": _int(rec["blockNumber"], "blockNumber"),
               "gas_used": _int(rec["gasUsed"], "gasUsed"),
               "gas_price": (None if legacy
                             else _int(rec["effectiveGasPrice"], "effectiveGasPrice"))}
        reduced = aa.reduce_receipt(rec)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"receipt lacks a field this script needs ({exc!r})") from exc
    for key, name in (("gas_l1", "gasUsedForL1"), ("l1_fee", "l1Fee")):
        out[key] = _int(rec[name], name) if rec.get(name) is not None else None
    out["operator_fee"] = [_int(rec[f], f) if rec.get(f) is not None else None
                           for f in OPERATOR_FEE_FIELDS]
    out["approvals"], out["transfers"] = reduced["approvals"], reduced["transfers"]
    return out


def fee_wei(fields: dict, chain: str) -> int:
    """Fee of a transaction in wei by the chain's rule (see the module docstring)."""
    rule = FEE_RULES.get(chain)
    if rule is None:
        raise ValueError(f"no fee rule for chain {chain!r}; known: {sorted(FEE_RULES)}")
    base = fields["gas_used"] * fields["gas_price"]
    if rule == "arbitrum":
        return base
    if any(v for v in fields["operator_fee"] if v):
        raise NotImplementedError(f"{fields['tx']}: operator fee present; not modelled")
    if fields["l1_fee"] is None:
        raise ValueError(f"{fields['tx']}: OP Stack receipt without l1Fee")
    return base + fields["l1_fee"]


def _ask(method: str, items: list, url: str, call) -> dict:
    """One batch: {item: result} for the answers that carry a result object."""
    if method in ("eth_getTransactionReceipt", "eth_getTransactionByHash"):
        calls = [{"jsonrpc": "2.0", "id": j, "method": method, "params": [h]}
                 for j, h in enumerate(items)]
    else:
        calls = [{"jsonrpc": "2.0", "id": j, "method": method, "params": [hex(b), False]}
                 for j, b in enumerate(items)]
    out = {}
    for r in call(calls, url) or []:
        if isinstance(r, dict) and isinstance(r.get("result"), dict):
            j = r.get("id")
            if isinstance(j, int) and 0 <= j < len(items):
                out[items[j]] = r["result"]
    return out


def _receipt_value(item: str, result: dict) -> dict | None:
    """Parsed receipt, or None when the node answered for another transaction."""
    if str(result.get("transactionHash", "")).lower() != item.lower():
        return None
    return parse_receipt(result)


def _transaction_value(item: str, result: dict) -> int | None:
    """The transaction's gasPrice, or None when the node answered for another transaction.
    Raises ValueError when the field is missing or not a hex quantity."""
    if str(result.get("hash", "")).lower() != item.lower():
        return None
    if "gasPrice" not in result:
        raise ValueError(f"transaction {item} has no gasPrice")
    return _int(result["gasPrice"], "gasPrice")


def legacy_hashes(chain: str, receipts: dict) -> list[str]:
    """Hashes of the confirmed receipts without effectiveGasPrice. Raises ValueError when one lies
    outside the legacy period of its chain (or the chain has none)."""
    out = sorted(h for h, f in receipts.items() if f["gas_price"] is None)
    bound = LEGACY_BEFORE.get(chain)
    outside = [h for h in out if bound is None or receipts[h]["block"] >= bound]
    if outside:
        raise ValueError(f"{len(outside)} receipt(s) of {chain} without effectiveGasPrice outside "
                         f"the legacy period (first: {outside[0]})")
    return out


def _block_value(item: int, result: dict) -> int | None:
    """Block timestamp, or None when the node answered for another block."""
    try:
        if int(result["number"], 16) != item:
            return None
        return int(result["timestamp"], 16)
    except (KeyError, TypeError, ValueError):
        return None


def _confirmed(cache: dict, kind: str, item, endpoints: list[str]) -> bool:
    """True when at least MIN_SOURCES endpoints returned `item` and all returned one value."""
    values = [cache[(kind, item, u)] for u in endpoints if (kind, item, u) in cache]
    return len(values) >= MIN_SOURCES and all(v == values[0] for v in values[1:])


def observe(kind: str, items: list, endpoints: list[str], call, cache: dict,
            sink=None, offline: bool = False, passes: int = PASSES, log=print) -> dict:
    """Ask each item from the endpoints in turn and keep one observation per (item, endpoint).
    An endpoint is not asked for an item that MIN_SOURCES endpoints have already returned with
    one value (design, section 8, entry of 2026-12-03 on the endpoints asked).

    kind: "receipt" or "transaction" (items are hashes; a transaction gives its gasPrice) or
    "block" (items are block numbers). `cache`:
    {(kind, item, endpoint): value}, filled in place; `sink`: an open file that new observations
    are appended to as JSON lines. Returns {item: value} for the items that at least MIN_SOURCES
    endpoints returned, and counts. Raises RuntimeError when two endpoints return different
    values for one item: nothing is written then.
    """
    method, value_of = ({"receipt": ("eth_getTransactionReceipt", _receipt_value),
                         "transaction": ("eth_getTransactionByHash", _transaction_value),
                         "block": ("eth_getBlockByNumber", _block_value)}[kind])
    if not offline:
        for _ in range(passes):
            for url in endpoints:
                todo = [i for i in items if (kind, i, url) not in cache
                        and not _confirmed(cache, kind, i, endpoints)]
                step = aa.receipt_batch(url)
                for k in range(0, len(todo), step):
                    for item, result in _ask(method, todo[k:k + step], url, call).items():
                        value = value_of(item, result)
                        if value is None:
                            continue
                        cache[(kind, item, url)] = value
                        if sink:
                            sink.write(json.dumps({"kind": kind, "item": item, "endpoint": url,
                                                   "value": value}, separators=(",", ":")) + "\n")
            if all(_confirmed(cache, kind, i, endpoints)
                   or all((kind, i, u) in cache for u in endpoints) for i in items):
                break
    accepted, single, missing = {}, 0, 0
    for i in items:
        seen = {u: cache[(kind, i, u)] for u in endpoints if (kind, i, u) in cache}
        values = list(seen.values())
        if any(v != values[0] for v in values[1:]):
            raise RuntimeError(f"{kind} {i}: endpoints disagree ({sorted(seen)}); nothing is written")
        if len(values) >= MIN_SOURCES:
            accepted[i] = values[0]
        elif values:
            single += 1
        else:
            missing += 1
    log(f"{kind}: {len(accepted):,} of {len(items):,} confirmed by {MIN_SOURCES} endpoints")
    return {"values": accepted, "stats": {"asked": len(items), "confirmed": len(accepted),
                                          "single_source": single, "missing": missing,
                                          "endpoints": list(endpoints)}}


def load_observations(path: Path) -> dict:
    """The cache file as {(kind, item, endpoint): value}."""
    out = {}
    if path.exists():
        with path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    d = json.loads(line)
                    out[(d["kind"], d["item"], d["endpoint"])] = d["value"]
    return out


def record_problems(records: list[dict], receipts: dict) -> dict:
    """Records whose receipt is missing, failed, lacks the record or was sent by another account."""
    out = {"no_receipt": 0, "failed_transaction": 0, "record_not_in_receipt": 0,
           "sender_is_not_the_spender": 0}
    for r in records:
        f = receipts.get(r["tx"])
        if f is None:
            out["no_receipt"] += 1
            continue
        if f["status"] != 1:
            out["failed_transaction"] += 1
        if [r["log_index"], r["token"], r["owner"], r["spender"], True] not in f["approvals"]:
            out["record_not_in_receipt"] += 1
        if f["from"] != r["spender"]:
            out["sender_is_not_the_spender"] += 1
    return out


# ================================================================================================
# Prices
# ================================================================================================
def load_series(path: Path) -> dict[str, float]:
    with path.open(newline="", encoding="utf-8") as f:
        return {row["date"]: float(row["close_usd"]) for row in csv.DictReader(f)}


def load_prices(price_dir: Path = PRICE_DIR) -> tuple[dict, dict, dict]:
    """(primary series, cross-check series, provenance). Each file's sha256 must equal the one
    in the directory's manifest; otherwise ValueError."""
    manifest = json.loads((price_dir / "manifest.json").read_text())
    series, prov = {}, {"manifest": str(price_dir / "manifest.json")}
    for role, name in PRICE_FILES.items():
        path = price_dir / name
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != manifest[role]["sha256"] or manifest[role]["file"] != name:
            raise ValueError(f"{path}: sha256 {digest} does not match the price manifest")
        series[role] = load_series(path)
        prov[role] = {"file": name, "source": manifest[role]["source"], "sha256": digest,
                      "first": min(series[role]), "last": max(series[role])}
    return series["primary"], series["cross_check"], prov


def utc_day(timestamp: int) -> str:
    return dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).strftime("%Y-%m-%d")


def quarter(day: str) -> str:
    return f"{day[:4]}Q{(int(day[5:7]) - 1) // 3 + 1}"


# ================================================================================================
# Description
# ================================================================================================
def describe(values) -> dict:
    """Count, extremes, quantiles (linear interpolation), mean and sum; None-valued when empty."""
    v = np.asarray(list(values), dtype=float)
    if len(v) == 0:
        return {"n": 0, "min": None, **{f"q{int(q * 100)}": None for q in QUANTILES},
                "max": None, "mean": None, "sum": 0.0}
    return {"n": int(len(v)), "min": float(v.min()),
            **{f"q{int(q * 100)}": float(np.quantile(v, q)) for q in QUANTILES},
            "max": float(v.max()), "mean": float(v.mean()), "sum": float(v.sum())}


def build_table(counts: dict[str, dict[str, int]], receipts: dict, block_ts: dict, chain: str,
                price: dict) -> list[dict]:
    """One row per transaction of the secondary population (the primary is a subset).
    Raises ValueError for a day outside the price series."""
    rows = []
    for tx in sorted(counts[SECONDARY]):
        f = receipts[tx]
        day = utc_day(block_ts[f["block"]])
        if day not in price:
            raise ValueError(f"no ETH price for {day} (transaction {tx})")
        wei = fee_wei(f, chain)
        rows.append({"tx": tx, "block": f["block"], "day": day, "quarter": quarter(day),
                     "year": day[:4], "gas_used": f["gas_used"], "gas_l1": f["gas_l1"],
                     "gas_price_wei": f["gas_price"],
                     "gas_price_from_transaction": f.get("gas_price_from_transaction", False),
                     "l1_fee_wei": f["l1_fee"], "fee_wei": wei,
                     "fee_eth": wei / WEI_PER_ETH, "eth_usd": price[day],
                     "fee_usd": wei / WEI_PER_ETH * price[day],
                     "records": {p: counts[p].get(tx, 0) for p in POPULATIONS}})
    return rows


def summarise_rows(rows: list[dict], population: str) -> dict:
    """The description of one set of transactions for one population."""
    rows = [r for r in rows if r["records"][population] > 0]
    per_rec_eth, per_rec_usd = [], []
    for r in rows:
        k = r["records"][population]
        per_rec_eth += [r["fee_eth"] / k] * k
        per_rec_usd += [r["fee_usd"] / k] * k
    l1 = [r["gas_l1"] / r["gas_used"] for r in rows if r["gas_l1"] is not None and r["gas_used"]]
    return {"transactions": len(rows), "records": sum(r["records"][population] for r in rows),
            "days": [min(r["day"] for r in rows), max(r["day"] for r in rows)] if rows else None,
            "records_per_transaction": describe(r["records"][population] for r in rows),
            "transactions_priced_from_the_transaction":
                sum(1 for r in rows if r["gas_price_from_transaction"]),
            "gas_used_per_transaction": describe(r["gas_used"] for r in rows),
            "l1_gas_share": describe(l1) if l1 else None,
            "fee_eth_per_transaction": describe(r["fee_eth"] for r in rows),
            "fee_usd_per_transaction": describe(r["fee_usd"] for r in rows),
            "fee_eth_per_record": describe(per_rec_eth),
            "fee_usd_per_record": describe(per_rec_usd),
            "total_fee_wei": int(sum(r["fee_wei"] for r in rows))}


def summarise(rows: list[dict], population: str) -> dict:
    out = summarise_rows(rows, population)
    for period in ("year", "quarter"):
        keys = sorted({r[period] for r in rows if r["records"][population] > 0})
        out[f"by_{period}"] = {k: summarise_rows([r for r in rows if r[period] == k], population)
                               for k in keys}
    return out


def price_deviation(rows: list[dict], cross: dict) -> dict:
    """Relative deviation of the cross-check series from the primary on the days used."""
    days = sorted({r["day"] for r in rows})
    prim = {r["day"]: r["eth_usd"] for r in rows}
    dev = [abs(cross[d] - prim[d]) / prim[d] for d in days if d in cross]
    return {"days_used": len(days), "days_compared": len(dev),
            "mean_relative": float(np.mean(dev)) if dev else None,
            "max_relative": float(np.max(dev)) if dev else None}


# ================================================================================================
# Run
# ================================================================================================
def run(chain: str, rebuilt: dict, call, endpoints: list[str], cache: dict, sink=None,
        offline: bool = False, price_dir: Path = PRICE_DIR, log=print) -> tuple[dict, list[dict]]:
    """Receipts, blocks, fees and the description, for records rebuilt by `forged_records`.
    Returns (result, per-transaction table). Writes nothing but the observation `sink`."""
    if chain not in FEE_RULES:
        raise ValueError(f"no fee rule for chain {chain!r}; known: {sorted(FEE_RULES)}")
    t0 = time.time()
    records = rebuilt["records"]
    counts = population_counts(records)
    hashes = sorted(counts[SECONDARY])
    rec = observe("receipt", hashes, endpoints, call, cache, sink, offline, log=log)
    receipts = rec["values"]
    legacy = legacy_hashes(chain, receipts)
    txp = observe("transaction", legacy, endpoints, call, cache, sink, offline, log=log)
    receipts = {h: (f if f["gas_price"] is not None
                    else f | {"gas_price": txp["values"].get(h), "gas_price_from_transaction": True})
                for h, f in receipts.items()}
    problems = record_problems(records, receipts)
    blocks = sorted({f["block"] for f in receipts.values()})
    blk = observe("block", blocks, endpoints, call, cache, sink, offline, log=log)
    price, cross, prov = load_prices(price_dir)
    complete = (rec["stats"]["confirmed"] == len(hashes)
                and txp["stats"]["confirmed"] == len(legacy)
                and blk["stats"]["confirmed"] == len(blocks))
    rows = build_table(counts, receipts, blk["values"], chain, price) if complete else []
    result = {
        "chain": chain, "window": {"blocks": rebuilt["window"]},
        "design": "docs/EXPERIMENT_INJECTION.md, section 4"
                  + (" and section 8 (entry of 2026-12-03, gas price of legacy receipts)"
                     if legacy else ""),
        "fee_rule": FEE_RULES[chain], "periods": PERIOD_NOTE,
        "rebuilt": rebuilt["counts"],
        "receipts": rec["stats"], "gas_prices_from_transactions": txp["stats"],
        "blocks": blk["stats"], "records_checked": problems,
        "prices": prov | {"deviation_on_days_used": price_deviation(rows, cross)},
        "populations": {p: summarise(rows, p) for p in POPULATIONS} if complete else None,
        "note": "a description without a reading; the fees are those of transactions built for "
                "address poisoning, evidence of what such a record has cost, not a minimum",
        "seconds": round(time.time() - t0, 1),
    }
    return result, rows


def validate(result: dict, attribution: dict | None, of_record: bool) -> dict:
    """Completeness of the lookups, the record checks, internal sums, and agreement with the
    artefact of `approval_attribution.py` for the same window (required for a run of record)."""
    r, p = result["rebuilt"], result["populations"]
    checks = {
        "every_receipt_confirmed": result["receipts"]["confirmed"] == result["receipts"]["asked"],
        "every_block_confirmed": result["blocks"]["confirmed"] == result["blocks"]["asked"],
        "every_gas_price_from_a_transaction_confirmed":
            result["gas_prices_from_transactions"]["confirmed"]
            == result["gas_prices_from_transactions"]["asked"],
        "every_record_in_a_successful_receipt_sent_by_its_spender":
            not any(result["records_checked"].values()),
        "description_present": p is not None,
    }
    if p is not None:
        prim, sec = p[PRIMARY], p[SECONDARY]
        checks["records_add_up"] = sec["records"] == r["records"]
        checks["primary_within_secondary"] = (prim["transactions"] <= sec["transactions"]
                                              and prim["total_fee_wei"] <= sec["total_fee_wei"])
        checks["periods_add_up"] = all(
            sum(v["transactions"] for v in p[x][f"by_{per}"].values()) == p[x]["transactions"]
            and sum(v["total_fee_wei"] for v in p[x][f"by_{per}"].values()) == p[x]["total_fee_wei"]
            for x in POPULATIONS for per in ("year", "quarter"))
        checks["record_fees_add_up"] = all(
            abs(p[x]["fee_eth_per_record"]["sum"] - p[x]["fee_eth_per_transaction"]["sum"])
            <= 1e-9 * max(1.0, p[x]["fee_eth_per_transaction"]["sum"]) for x in POPULATIONS)
    if attribution is None:
        checks["same_forged_records_as_the_attribution"] = not of_record
        agreement = "no approval_attribution artefact for this window on disk"
    else:
        f = attribution["forged_pairs"]
        checks["same_forged_records_as_the_attribution"] = bool(
            attribution["window"]["blocks"] == result["window"]["blocks"]
            and attribution["candidates"]["pairs"] == r["candidate_pairs"]
            and f["pairs"] == r["forged_pairs"] and f["records"] == r["records"]
            and f["kept_in_raw"] == r["kept_in_raw"]
            and f["distinct_transaction_senders"] == r["distinct_transaction_senders"]
            and f["records_sent_by_the_named_spender"] == r["records_sent_by_the_named_spender"])
        agreement = "compared with the approval_attribution artefact of the same window"
    return {"ok": all(checks.values()), "checks": checks, "approval_attribution": agreement}


def manifest(chain_dir: Path) -> dict:
    """Script hashes, and whether each script is the version committed on `forged-edges`."""
    scripts = ["forged_record_fees.py", "approval_attribution.py", "self_authorization.py",
               "account_status.py", "edge_provenance.py", "deposit_reuse.py"]
    out = {"scripts_sha256": {}, "committed_on_forged_edges": {}}
    try:
        tip = subprocess.run(["git", "-C", str(REPO), "rev-parse", "refs/heads/forged-edges"],
                             capture_output=True, text=True, check=True).stdout.strip()
    except Exception as exc:                       # recorded, not hidden
        tip = f"unavailable: {exc}"
    for s in scripts:
        data = (HERE / s).read_bytes()
        out["scripts_sha256"][s] = hashlib.sha256(data).hexdigest()
        rel = (HERE / s).relative_to(REPO).as_posix()
        try:
            blob = subprocess.run(["git", "-C", str(REPO), "show", f"refs/heads/forged-edges:{rel}"],
                                  capture_output=True, check=True).stdout
            out["committed_on_forged_edges"][s] = blob == data
        except Exception:
            out["committed_on_forged_edges"][s] = False
    out |= {"forged_edges_tip": tip, "chain_dir": str(chain_dir),
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python": sys.version.split()[0], "numpy": np.__version__}
    return out


def artefact_name(chain: str, labels: str, window: list, pilot: bool, ok: bool) -> str:
    return aa.artefact_name(chain, labels, window, pilot, ok, stem="forged_record_fees")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--labels", choices=["dune", "arbiscan"], default="dune")
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--results-dir", default=str(REPO / "results"))
    ap.add_argument("--out-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--receipt-cache-dir", default=str(HERE.parent / "data" / "receipts"))
    ap.add_argument("--fee-cache-dir", default=str(HERE.parent / "data" / "fee_receipts"))
    ap.add_argument("--table-dir", default=None,
                    help="per-transaction table (default: the external run directory)")
    ap.add_argument("--workers", type=int, default=ep.DEFAULT_WORKERS)
    ap.add_argument("--limit-chunks", type=int, default=None, help="always a pilot")
    ap.add_argument("--of-record", action="store_true")
    ap.add_argument("--offline", action="store_true", help="receipts and blocks from the cache")
    a = ap.parse_args(argv)
    if a.of_record and a.limit_chunks:
        ap.error("--of-record and --limit-chunks exclude each other")
    if a.chain not in FEE_RULES:
        ap.error(f"no fee rule for {a.chain}")
    chain_dir = Path(a.approvals_dir) / a.chain
    endpoints = aa.RECEIPT_ENDPOINTS[a.chain]

    def status_fn(addresses):
        return acct.resolve(addresses, a.chain, offline=True, log=lambda *_: None)

    attribution_cache = aa.load_cache(Path(a.receipt_cache_dir) / f"{a.chain}.jsonl")
    rebuilt = forged_records(a.chain, chain_dir, Path(a.results_dir), status_fn,
                             attribution_cache, a.labels, a.workers, a.limit_chunks)
    cache_path = Path(a.fee_cache_dir) / f"{a.chain}.jsonl"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache = load_observations(cache_path)
    with cache_path.open("a", encoding="utf-8") as sink:
        result, rows = run(a.chain, rebuilt, aa.receipt_call, endpoints, cache,
                           None if a.offline else sink, a.offline)
    result["run_status"] = "of record" if a.of_record else "pilot"
    out_dir = Path(a.out_dir)
    att_path = out_dir / aa.artefact_name(a.chain, a.labels, result["window"]["blocks"],
                                          not a.of_record, True)
    attribution = json.loads(att_path.read_text()) if att_path.exists() else None
    result["validation"] = validate(result, attribution, a.of_record)
    result["manifest"] = manifest(chain_dir)
    name = artefact_name(a.chain, a.labels, result["window"]["blocks"], not a.of_record,
                         result["validation"]["ok"])
    out = out_dir / name
    out.write_text(json.dumps(result, indent=2) + "\n")
    table_dir = Path(a.table_dir) if a.table_dir else DEFAULT_TABLE_ROOT / a.chain / "fees"
    table_dir.mkdir(parents=True, exist_ok=True)
    (table_dir / name.replace(".json", "_transactions.json")).write_text(
        json.dumps(rows, indent=1) + "\n")
    print(summary_line(a.chain, result, out))
    return 0 if result["validation"]["ok"] else 1


def summary_line(chain: str, result: dict, out) -> str:
    """The closing line of a run; an output population without transactions has no median."""
    pr = (result["populations"] or {}).get(PRIMARY)
    return (f"{chain} [{result['run_status']}] validation "
            f"{'ok' if result['validation']['ok'] else 'FAILED'}; "
            + (f"{pr['transactions']:,} transactions in the output population, median fee per "
               f"record {pr['fee_usd_per_record']['q50']:.4f} USD"
               if pr and pr["transactions"] else "no transaction in the output population")
            + f" -> {out}")


if __name__ == "__main__":
    sys.exit(main())
