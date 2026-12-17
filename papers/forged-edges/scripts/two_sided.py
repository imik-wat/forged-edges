#!/usr/bin/env python3
"""E15: the self-authorization heuristic with evidence from both accounts (two-sided pairs).

Purpose
-------
Design: `docs/EXPERIMENT_TWO_SIDED.md` (fixed and timestamped before the pull). A candidate pair
(o, s) is two-sided if some transaction draws for it: s sent the transaction directly to a registry
token, its input is `transferFrom(o, g, w)` with w > 0, and its logs hold the Transfer of w from o
to g by that token. Under assumption (A3) of the manuscript, such a transaction needs an allowance
that o gave to s. This script pulls the drawing candidates from HyperSync, decodes them, forms the
two-sided arm on the frames of `pair_frame.py`, and compares its output with the no-forged arm and
with E_minus.

Architecture
------------
`pull` (network, HyperSync, one chain) -> parquet files and a manifest under
`/Volumes/Crucial X9/forged_edges_runs/e15/<chain>/`. `decode` (pure) classifies one transaction.
`drawing` (pure) turns the pulled tables into counts and the set of drawing pairs. `second_source`
(network, public endpoints) checks a seeded sample against receipts. `run` (pure apart from the
inputs it is given) forms the arm, the outputs, the comparisons, the set N and the classes.

Usage
-----
    two_sided.py pull <chain>             # prints row counts and rounds only
    two_sided.py run <chain> [--of-record]

Inputs: the frames (`pair_frame.load`), the artefacts of record (registry from
`results/reference_<chain>_*.json`, attribution and E8 artefacts through the frame), the account
kinds cache (`data/account_status/<chain>.json`, read only), the exchange list of the run of record
(`deposit_reuse.load_exchange_addresses`, source `dune`).
Outputs: `results/two_sided_<chain>_w<window>[_DEV].json`.
Failure modes: a pull that does not reach the last block, makes no progress or exceeds its rounds
(RuntimeError); a pull whose manifest digests differ from its files (TwoSidedError); a sample that
contradicts the second source (TwoSidedError); a registry that differs from the artefact of record
(TwoSidedError).
Complexity: the pull is O(blocks scanned) on the server; `drawing` is O(transactions + logs);
`run` is O(candidate pairs) plus three runs of the heuristic.
Limitations: see section 9 of the design (no state reads, no audit of (A3), draws through
contracts or batches not seen).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import random
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parents[1]
for p in (str(HERE), str(REPO / "analysis")):
    if p not in sys.path:
        sys.path.insert(0, p)

DESIGN = ROOT / "docs" / "EXPERIMENT_TWO_SIDED.md"
PULL_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/e15")
CHAINS = ("arbitrum-one", "optimism", "base")
E8_CHAINS = ("arbitrum-one", "optimism")
LAST_BLOCK = {"arbitrum-one": 491701806, "optimism": 155265270, "base": 49743280}
SELECTOR = "0x23b872dd"                       # transferFrom(address,address,uint256)
TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
INPUT_BYTES = 4 + 3 * 32
SAMPLE, SAMPLE_SEED = 200, 15
REASONS = ("status", "input_longer", "input_malformed", "zero_amount", "self",
           "logs_missing", "no_matching_transfer", "draws")


class TwoSidedError(Exception):
    """A check of the design failed."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def hexstr(v) -> str:
    """Lower-case 0x hex string of a value that HyperSync returns as bytes or as a string."""
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray, memoryview)):
        return "0x" + bytes(v).hex()
    s = str(v).lower()
    return s if s.startswith("0x") else "0x" + s


def word_address(word: str) -> str | None:
    """The address in a 32-byte word (64 hex digits), or None if its twelve high bytes are not 0."""
    if len(word) != 64 or word[:24] != "0" * 24:
        return None
    return "0x" + word[24:]


# --- decoding (section 3 of the design) ------------------------------------------------------
def decode(tx: dict, logs: list[dict]) -> tuple[str, str | None, str | None, int | None]:
    """Classify one selected transaction: (reason, owner o, spender s, amount w).

    tx: {"from", "to", "input", "status"}; logs: the logs of that transaction, each {"address",
    "topic0", "topic1", "topic2", "data"} (hex strings). The reason is the first condition of the
    design that fails, or "draws". Pure."""
    if int(tx.get("status") or 0) != 1:
        return "status", None, None, None
    data = hexstr(tx["input"])[2:]
    if not data.startswith(SELECTOR[2:]) or len(data) < 2 * INPUT_BYTES:
        return "input_malformed", None, None, None
    if len(data) > 2 * INPUT_BYTES:
        return "input_longer", None, None, None
    o, g = word_address(data[8:72]), word_address(data[72:136])
    if o is None or g is None:
        return "input_malformed", None, None, None
    w = int(data[136:200], 16)
    if w == 0:
        return "zero_amount", o, None, None
    s, token = hexstr(tx["from"]), hexstr(tx["to"])
    if s == o:
        return "self", o, s, w
    if not logs:
        return "logs_missing", o, s, w
    for lg in logs:
        if (hexstr(lg.get("address")) == token and hexstr(lg.get("topic0")) == TRANSFER_TOPIC0
                and lg.get("topic1") is not None and lg.get("topic2") is not None
                and word_address(hexstr(lg["topic1"])[2:]) == o
                and word_address(hexstr(lg["topic2"])[2:]) == g
                and len(hexstr(lg.get("data"))) == 66 and int(hexstr(lg["data"]), 16) == w):
            return "draws", o, s, w
    return "no_matching_transfer", o, s, w


def drawing(transactions: list[dict], logs: list[dict], registry: set[str]) -> dict:
    """Counts by reason and the drawing pairs {(o, s): number of drawing transactions}.

    transactions: dicts with "hash", "from", "to", "input", "status"; logs: dicts with
    "transaction_hash" and the log fields. A transaction whose target is outside the registry
    raises (the selection should not return it)."""
    by_tx: dict[str, list[dict]] = {}
    for lg in logs:
        by_tx.setdefault(hexstr(lg["transaction_hash"]), []).append(lg)
    counts = dict.fromkeys(REASONS, 0)
    pairs: dict[tuple[str, str], int] = {}
    seen = set()
    for tx in transactions:
        h = hexstr(tx["hash"])
        if h in seen:
            raise TwoSidedError(f"transaction {h} returned twice")
        seen.add(h)
        if hexstr(tx["to"]) not in registry:
            raise TwoSidedError(f"transaction {h} has a target outside the registry")
        reason, o, s, _ = decode(tx, by_tx.get(h, []))
        counts[reason] += 1
        if reason == "draws":
            pairs[(o, s)] = pairs.get((o, s), 0) + 1
    return {"transactions": len(transactions), "by_reason": counts,
            "drawing_pairs": len(pairs), "_pairs": pairs}


# --- the arm and its comparisons (sections 4 to 6) --------------------------------------------
def two_sided_mask(frame: dict, pairs: dict) -> np.ndarray:
    """Per candidate pair: does some transaction draw for it?"""
    idx = {a.lower(): i for i, a in enumerate(frame["nodes"])}
    n = np.int64(frame["n_nodes"])
    keys = [idx[o] * n + idx[s] for (o, s) in pairs if o in idx and s in idx]
    codes = frame["o_ids"].astype(np.int64) * n + frame["s_ids"]
    return np.isin(codes, np.asarray(keys, np.int64))


def set_n(frame: dict, pairs: dict, kinds: dict[str, str], exchanges: set[str],
          active: str) -> dict:
    """Section 5: drawing pairs that are not candidate pairs, with o != s, s not an exchange, and
    neither account known to be other than an active EOA."""
    idx = {a.lower(): i for i, a in enumerate(frame["nodes"])}
    n = int(frame["n_nodes"])
    cand = set((frame["o_ids"].astype(np.int64) * n + frame["s_ids"]).tolist())
    size = known_active = 0
    for (o, s) in pairs:
        if o == s or s in exchanges:
            continue
        if o in idx and s in idx and idx[o] * n + idx[s] in cand:
            continue
        ko, ks = kinds.get(o), kinds.get(s)
        if (ko is not None and ko != active) or (ks is not None and ks != active):
            continue
        size += 1
        known_active += int(ko == active and ks == active)
    return {"pairs": size, "both_known_active": known_active}


def run(chain: str, frame: dict, pairs: dict, kinds: dict[str, str], exchanges: set[str],
        active: str) -> dict:
    """The two-sided arm, its output and comparisons, N and the classes. Pure."""
    import reference_checks as rc
    import review_checks as rv
    import self_authorization as sa
    masks = rc.arm_masks(frame)
    two = two_sided_mask(frame, pairs)
    arms = {"no_forged": masks["no_forged"], "two_sided": two}
    if "E_minus" in masks:
        arms["E_minus"] = masks["E_minus"]
    h = rc.outputs(frame, arms)
    n = frame["n_nodes"]
    kept_two = rv.kept_mask(frame, h["two_sided"])
    comparisons, kept_share = {}, {}
    for ref in [a for a in ("no_forged", "E_minus") if a in arms]:
        comparisons[f"{ref}_vs_two_sided"] = sa.compare(h[ref], h["two_sided"], n)
        kr = rv.kept_mask(frame, h[ref])
        kept_share[ref] = {"kept_pairs": int(kr.sum()), "of_which_two_sided": int((kr & two).sum()),
                           "share": float((kr & two).sum() / kr.sum()) if kr.sum() else 0.0}
    cls = np.asarray(frame["columns"]["class"])
    classes = {str(c): {"pairs": int((two & (cls == c)).sum()),
                        "kept": int((kept_two & (cls == c)).sum())} for c in sorted(set(cls))}
    return {"chain": chain, "window": list(frame["window"]),
            "two_sided": {"pairs": int(two.sum()), "kept": int(kept_two.sum()),
                          "output": h["two_sided"]["summary"]},
            "comparisons": comparisons,
            "readings": {k: v["reading"] for k, v in comparisons.items()},
            "kept_pairs_of_reference_in_two_sided": kept_share,
            "set_n": set_n(frame, pairs, kinds, exchanges, active),
            "classes": classes,
            "candidate_pairs": int(len(two))}


# --- network parts ------------------------------------------------------------------------------
def registry_of(chain: str, results_dir: Path) -> list[str]:
    """Registry contracts of record (inputs_described.registry.contracts of the E13 artefact)."""
    files = sorted(results_dir.glob(f"reference_{chain}_w*.json"))
    files = [f for f in files if "_DEV" not in f.name and "VALIDATION" not in f.name]
    if len(files) != 1:
        raise TwoSidedError(f"expected one reference artefact for {chain}, found {len(files)}")
    reg = json.loads(files[0].read_text())["inputs_described"]["registry"]
    out = sorted(c["address"].lower() for c in reg["contracts"])
    if len(out) != reg["tokens"]:
        raise TwoSidedError("registry contracts do not match the registry count")
    return out


def pull(chain: str, results_dir: Path, out_root: Path = PULL_DIR, client=None,
         max_rounds: int = 200_000, log=print) -> dict:
    """Section 2: one HyperSync query with JOIN_ALL; writes transactions.parquet, logs.parquet
    and manifest.json under out_root/chain. Returns the manifest."""
    import pyarrow as pa
    import pyarrow.parquet as pq
    from hypersync import (FieldSelection, JoinMode, LogField, Query, StreamConfig,
                           TransactionField, TransactionSelection)
    registry = registry_of(chain, results_dir)
    last = LAST_BLOCK[chain]
    if client is None:
        from src.fetch_hypersync_tx import make_client
        client = make_client(chain)
    sel = [TransactionSelection(to=registry, sighash=[SELECTOR], status=1)]
    fs = FieldSelection(
        transaction=[TransactionField.HASH, TransactionField.BLOCK_NUMBER,
                     TransactionField.TRANSACTION_INDEX, TransactionField.FROM,
                     TransactionField.TO, TransactionField.INPUT, TransactionField.STATUS,
                     TransactionField.KIND],
        log=[LogField.LOG_INDEX, LogField.ADDRESS, LogField.TOPIC0, LogField.TOPIC1,
             LogField.TOPIC2, LogField.DATA, LogField.TRANSACTION_HASH])

    async def collect():
        txs, lgs, cursor, rounds = [], [], 0, 0
        while cursor <= last:
            q = Query(from_block=cursor, to_block=last + 1, transactions=sel, field_selection=fs,
                      join_mode=JoinMode.JOIN_ALL)
            res = await client.collect_arrow(q, StreamConfig())
            rounds += 1
            t = getattr(res.data, "transactions", None)
            g = getattr(res.data, "logs", None)
            if t is not None and t.num_rows:
                txs.append(t)
            if g is not None and g.num_rows:
                lgs.append(g)
            nxt = res.next_block
            if nxt is None or nxt <= cursor:
                raise RuntimeError(f"no forward progress at block {cursor} (next {nxt})")
            cursor = nxt
            if rounds % 50 == 0:
                log(f"{chain}: round {rounds}, block {cursor:,} of {last:,}")
            if rounds >= max_rounds:
                raise RuntimeError(f"exceeded {max_rounds} rounds at block {cursor}")
        if cursor < last + 1:
            raise RuntimeError(f"pull stopped at block {cursor} before {last + 1}")
        return txs, lgs, rounds, cursor

    txs, lgs, rounds, reached = asyncio.run(collect())
    d = out_root / chain
    d.mkdir(parents=True, exist_ok=True)
    tt = pa.concat_tables(txs, promote_options="default") if txs else pa.table({})
    lt = pa.concat_tables(lgs, promote_options="default") if lgs else pa.table({})
    pq.write_table(tt, d / "transactions.parquet")
    pq.write_table(lt, d / "logs.parquet")
    manifest = {"chain": chain, "design_sha256": sha256_file(DESIGN), "registry": registry,
                "selector": SELECTOR, "blocks": [0, last], "reached": reached, "rounds": rounds,
                "transactions": tt.num_rows, "logs": lt.num_rows,
                "files": {f: sha256_file(d / f) for f in ("transactions.parquet", "logs.parquet")},
                "pulled_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (d / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    log(f"{chain}: {tt.num_rows:,} transactions, {lt.num_rows:,} logs, {rounds} rounds")
    return manifest


def load_pull(chain: str, out_root: Path = PULL_DIR) -> tuple[list[dict], list[dict], dict]:
    """The pulled tables as lists of dicts, after checking the manifest digests."""
    import pyarrow.parquet as pq
    d = out_root / chain
    manifest = json.loads((d / "manifest.json").read_text())
    for f, digest in manifest["files"].items():
        if sha256_file(d / f) != digest:
            raise TwoSidedError(f"{f} differs from its manifest")
    tx = pq.read_table(d / "transactions.parquet").to_pylist()
    lg = pq.read_table(d / "logs.parquet").to_pylist()
    if len(tx) != manifest["transactions"] or len(lg) != manifest["logs"]:
        raise TwoSidedError("row counts differ from the manifest")
    return tx, lg, manifest


def second_source(chain: str, transactions: list[dict], logs: list[dict], call=None,
                  log=print) -> dict:
    """Section 2: a seeded sample of SAMPLE transactions asked again from a public endpoint."""
    import approval_attribution as aa
    if call is None:
        from src.token_meta import _rpc_batch

        def call(calls, url):
            return _rpc_batch(calls, url, retries=aa.RECEIPT_RETRIES)
    hashes = sorted(hexstr(t["hash"]) for t in transactions)
    sample = random.Random(SAMPLE_SEED).sample(hashes, min(SAMPLE, len(hashes)))
    by_hash = {hexstr(t["hash"]): t for t in transactions}
    by_tx: dict[str, list[dict]] = {}
    for lg in logs:
        by_tx.setdefault(hexstr(lg["transaction_hash"]), []).append(lg)
    answered, checked = {}, 0
    for url in aa.RECEIPT_ENDPOINTS[chain]:
        want = [h for h in sample if h not in answered]
        step = aa.RECEIPT_BATCH_LIMIT.get(url, 20) // 2 or 1
        for i in range(0, len(want), step):
            part = want[i:i + step]
            calls = []
            for k, h in enumerate(part):
                calls.append({"jsonrpc": "2.0", "id": 2 * k, "method": "eth_getTransactionByHash",
                              "params": [h]})
                calls.append({"jsonrpc": "2.0", "id": 2 * k + 1,
                              "method": "eth_getTransactionReceipt", "params": [h]})
            try:
                res = {r.get("id"): r.get("result") for r in call(calls, url)}
            except Exception as exc:  # an endpoint that fails is left for the next one
                log(f"{chain}: {url} failed ({type(exc).__name__})")
                break
            for k, h in enumerate(part):
                body, rec = res.get(2 * k), res.get(2 * k + 1)
                if body and rec and hexstr(body.get("hash")) == h:
                    answered[h] = (body, rec)
    for h, (body, rec) in answered.items():
        t = by_hash[h]
        mine = sorted((hexstr(g["address"]), hexstr(g["topic1"]), hexstr(g["topic2"]),
                       hexstr(g["data"])) for g in by_tx.get(h, [])
                      if hexstr(g.get("topic0")) == TRANSFER_TOPIC0)
        theirs = sorted((g["address"].lower(), g["topics"][1].lower(), g["topics"][2].lower(),
                         g["data"].lower()) for g in rec.get("logs", [])
                        if len(g.get("topics", [])) == 3 and g["topics"][0].lower() == TRANSFER_TOPIC0)
        same = (hexstr(body["from"]) == hexstr(t["from"]) and hexstr(body["to"]) == hexstr(t["to"])
                and hexstr(body["input"]) == hexstr(t["input"])
                and int(rec["status"], 16) == int(t["status"]) and mine == theirs)
        if not same:
            raise TwoSidedError(f"{chain}: transaction {h} differs from the second source")
        checked += 1
    return {"sample": len(sample), "agreeing": checked, "not_returned": len(sample) - checked,
            "seed": SAMPLE_SEED}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("step", choices=("pull", "run"))
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    ap.add_argument("--of-record", action="store_true")
    a = ap.parse_args(argv)
    results_dir = Path(a.results_dir)
    if a.step == "pull":
        pull(a.chain, results_dir)
        return 0
    import account_status as acct
    import deposit_reuse as dr
    import pair_frame as pf
    t0 = time.time()
    tx, lg, manifest = load_pull(a.chain)
    registry = set(registry_of(a.chain, results_dir))
    if set(manifest["registry"]) != registry:
        raise TwoSidedError("the pull used another registry")
    d = drawing(tx, lg, registry)
    src = second_source(a.chain, tx, lg)
    frame, frame_sha = pf.load(a.chain, with_e11=a.chain in E8_CHAINS, artefacts_dir=results_dir)
    kinds, _ = acct.load_cache(acct.CACHE_DIR / f"{a.chain}.json")
    exch_m, _ = dr.load_exchange_addresses(a.chain, "dune")
    exchanges = {"0x" + bytes(r).hex() for r in np.asarray(exch_m, np.uint8)}
    result = run(a.chain, frame, d["_pairs"], kinds, exchanges, acct.EOA_ACTIVE)
    result["data"] = {k: v for k, v in d.items() if not k.startswith("_")}
    result["second_source"] = src
    result["design"] = "docs/EXPERIMENT_TWO_SIDED.md"
    result["run_status"] = "of record" if a.of_record else "development"
    result["manifest"] = {
        "design_sha256": sha256_file(DESIGN),
        "code_sha256": {p: sha256_file(HERE / p) for p in
                        ("two_sided.py", "reference_checks.py", "review_checks.py",
                         "pair_frame.py", "self_authorization.py", "account_status.py")},
        "pull_manifest": manifest, "frame_sha256": frame_sha,
        "frame_artefacts": frame["artefacts"],
        "account_kinds_sha256": sha256_file(acct.CACHE_DIR / f"{a.chain}.json"),
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    result["seconds"] = round(time.time() - t0, 1)
    w = frame["window"]
    name = f"two_sided_{a.chain}_w{w[0]}-{w[1]}" + ("" if a.of_record else "_DEV") + ".json"
    (results_dir / name).write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: written {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
