#!/usr/bin/env python3
"""Independent re-derivation of the run of record of `scripts/undecided_pairs.py` (E8).

Purpose
-------
E8 decides some undecided pairs of the attribution by two kinds of evidence (R1: a permit in the
transaction input whose signature recovers to the owner; R3: a transaction sent to the owner's
address), checks the forged class (F1), and reads the loss of the restricted heuristic. This
script derives those counts again with code that imports nothing from
`papers/forged-edges/scripts`. It reuses the pure functions of `rederive_attribution.py` (chunk
scan, record kind, pair class, union-find, shares) and the arm of `rederive_limits.py`. It is
written from the rule text of `docs/EXPERIMENT_UNDECIDED.md`, not from the script's code. Its
signature code is libsecp256k1 (`coincurve`) and its keccak-256 is `pycryptodome`'s (decision A3),
so it shares no cryptographic code with the script.

Shared inputs (taken as data, a defect in them is NOT detected): the Approval chunks, the account
kinds, the token registry, the pinned exchange list, the cached receipts, the cached transaction
bodies (`data/transactions/<chain>.jsonl`), the cached state answers (`data/calls/<chain>.jsonl`)
and the pinned token list.
Part 1 (offline): classes old / primary / r1_only / listed, the counts of R and F1, the arms at the
limit of ten and their comparisons, compared with the artefact.
Part 2 (network, public chain data only): for every record that R1 or R3 resolves, or F1
contradicts, in the raw output, the transaction is fetched from a provider that did not serve the
cache, compared field by field (from, to, input) and checked again. Each other provider is asked in
turn until one returns the transaction (two passes). Changed on 2026-11-23 after the first run on
Arbitrum asked only the first other provider, drpc, which returns no result for many older
transactions: 30 of 645 records were served, all 30 identical to the cache (that output is kept as
`rederive_undecided_arbitrum-one_first_run.json`). Part 1 was not changed.
Not re-derived: the traces of D2 (a description).
Outputs: `verification/rederive_undecided_<chain>.json` (counts and agreement, no address).
Failure modes: a missing input raises; exit status 1 if any count disagrees, a fetched transaction
differs from the cache, or a transaction is served by no other provider.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.request
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import coincurve
from Crypto.Hash import keccak as _keccak

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import rederive_attribution as ra  # noqa: E402
import rederive_limits as rl  # noqa: E402

FE, REPO = ra.FE, ra.REPO
LIMIT = 10
TOKEN_LIST = Path("/Volumes/Crucial X9/forged_edges_runs/e8/tokenlist/uniswap_default_tokenlist.json")
CHAIN_ID = {"arbitrum-one": 42161, "optimism": 10}
RAW_ENDPOINTS = {"arbitrum-one": ["https://arb1.arbitrum.io/rpc", "https://arbitrum.drpc.org",
                                  "https://arbitrum.gateway.tenderly.co"],
                 "optimism": ["https://mainnet.optimism.io", "https://10.rpc.thirdweb.com",
                              "https://optimism.drpc.org", "https://optimism.gateway.tenderly.co"]}
RAW_PACE = 2.0      # seconds after every request (mainnet.optimism.io allows about 30 a minute)
RAW_ROUNDS = 2      # passes over the other providers before a transaction counts as not served
WINDOW = 4


def k256(b: bytes) -> bytes:
    h = _keccak.new(digest_bits=256)
    h.update(b)
    return h.digest()


TH_2612 = k256(b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")
TH_DAI = k256(b"Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)")
SEL_DS = "0x" + k256(b"DOMAIN_SEPARATOR()").hex()[:8]
SEL_NONCES = "0x" + k256(b"nonces(address)").hex()[:8]


def signer(digest: bytes, v: int, r: int, s: int) -> str | None:
    """Address that signed `digest`, by libsecp256k1; None if the signature names no key."""
    rec = v - 27 if v in (27, 28) else v
    if rec not in (0, 1) or not (0 < r < 2**256 and 0 < s < 2**256):
        return None
    try:
        pub = coincurve.PublicKey.from_signature_and_message(
            r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([rec]), digest, hasher=None)
    except Exception:                                            # noqa: BLE001 - invalid signature
        return None
    return k256(pub.format(compressed=False)[1:])[12:].hex()


def permit_signed(input_hex: str, owner: str, spender: str, ds_hex: str | None,
                  nonce_hex: str | None) -> bool:
    """owner, spender: 40 hex digits. Searches the input as hex text at even positions."""
    if ds_hex is None or not re.fullmatch(r"0x[0-9a-f]{64}", ds_hex or ""):
        return False
    ds = bytes.fromhex(ds_hex[2:])
    text = input_hex[2:].lower()
    key = "0" * 24 + owner + "0" * 24 + spender
    n0 = int(nonce_hex, 16) if nonce_hex and re.fullmatch(r"0x[0-9a-f]{64}", nonce_hex) else None
    for m in re.finditer("(?=" + key + ")", text):
        i = m.start()
        if i % 2:
            continue
        words = [int(text[i + 128 + 64 * k:i + 192 + 64 * k], 16)
                 for k in range(6) if len(text) >= i + 192 + 64 * k]
        ow, sp = bytes.fromhex("0" * 24 + owner), bytes.fromhex("0" * 24 + spender)
        if len(words) >= 5 and n0 is not None:
            value, deadline, v, r, s = words[:5]
            for n in range(n0, n0 + WINDOW):
                st = k256(TH_2612 + ow + sp + value.to_bytes(32, "big") + n.to_bytes(32, "big")
                          + deadline.to_bytes(32, "big"))
                if signer(k256(b"\x19\x01" + ds + st), v, r, s) == owner:
                    return True
        if len(words) >= 6 and words[2] in (0, 1):
            nonce, expiry, allowed, v, r, s = words[:6]
            st = k256(TH_DAI + ow + sp + nonce.to_bytes(32, "big") + expiry.to_bytes(32, "big")
                      + allowed.to_bytes(32, "big"))
            if signer(k256(b"\x19\x01" + ds + st), v, r, s) == owner:
                return True
    return False


def self_check() -> None:
    """The published EIP-155 example must recover to the address of its key."""
    secret = bytes.fromhex("46" * 32)
    want = k256(coincurve.PrivateKey(secret).public_key.format(compressed=False)[1:])[12:].hex()
    digest = bytes.fromhex("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53")
    got = signer(digest, 0, 18515461264373351373200002665853028612451056578545711640558177340181847433846,
                 46948507304638947509940763649030358759909902576025900602547168820602576006531)
    if got != want:
        raise RuntimeError("signature self-check failed")


def load(chain: str, workers: int) -> dict:
    """Candidates, records of the pairs without a positive registry record, their kinds."""
    import pyarrow as pa
    sys.path.insert(0, str(REPO / "analysis"))
    from src.registry import load_token_registry

    registry = {"0x" + a.lower().removeprefix("0x") for a in load_token_registry(chain).legit_addresses}
    status = json.loads((FE / "data" / "account_status" / f"{chain}.json").read_text())["status"]
    active = sorted(a.lower()[2:] for a, k in status.items() if k == "a")
    sql = (FE / "data" / "labels" / "dune-spellbook" / "cex_evms_addresses.sql").read_text()
    exchanges = {a.lower()[2:] for a in re.findall(r"\(\s*(0x[0-9a-fA-F]{40})\s*,", sql)}
    chunks = sorted(p for p in (REPO / "data" / "raw" / "hypersync_approvals" / chain).glob("chunk_*")
                    if (p / "_DONE").exists() and (p / "logs.parquet").exists())
    with ProcessPoolExecutor(max_workers=workers, initializer=ra._init, initargs=(active,)) as pool:
        parts = list(pool.map(ra.scan, [str(c / "logs.parquet") for c in chunks]))
    table = pa.concat_tables([p[3] for p in parts]).combine_chunks()
    col = {name: table.column(name).to_pylist() for name in table.column_names}
    n = table.num_rows
    positive: dict = {}
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        positive[key] = positive.get(key, False) or (col["token"][i] in registry and not col["zero"][i])
    cand = {p for p in positive if p[1] not in exchanges}
    without = {p for p in cand if not positive[p]}
    receipts = {}
    with open(FE / "data" / "receipts" / f"{chain}.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                d = json.loads(line)
                receipts[d["tx"].lower()] = d["receipt"]
    recs: dict = {p: [] for p in without}
    for i in range(n):
        key = (col["owner"][i], col["spender"][i])
        if key in recs:
            tok, zero, tx, li = col["token"][i], col["zero"][i], col["tx"][i], int(col["li"][i])
            recs[key].append({"tok": tok, "zero": zero, "tx": tx, "li": li, "reg": tok in registry,
                              "kind": ra.record_kind(key[0], tok in registry, zero, li, tok,
                                                     receipts.get(tx))})
    if any(not v for v in recs.values()):
        raise RuntimeError("a candidate pair without a record")
    cls = {p: "owner_caused" for p in cand - without}
    cls.update({p: ra.pair_class([r["kind"] for r in v]) for p, v in recs.items()})
    return {"cand": cand, "cls": cls, "recs": recs, "receipts": receipts, "chunks": chunks}


def fetch_raw(url: str, tx: str) -> dict | None:
    """`eth_getTransactionByHash` at `url`; None unless it returns the transaction asked for."""
    req = urllib.request.Request(url, data=json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionByHash", "params": [tx]}).encode(),
        headers={"content-type": "application/json", "user-agent": "research-client"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            t = json.loads(resp.read()).get("result")
    except Exception:                                   # noqa: BLE001 - counted as not served
        return None
    if not isinstance(t, dict) or (t.get("hash") or "").lower() != tx:
        return None
    return t


def block_of(chunks: list, txs: set) -> dict:
    """Block of each transaction in `txs`, read from the chunks (ra.scan keeps no block)."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq
    out = {}
    want = list(txs)
    for c in chunks:
        t = pq.read_table(c / "logs.parquet", columns=["transaction_hash", "block_number"])
        h = pc.utf8_lower(t["transaction_hash"])
        m = pc.is_in(h, value_set=__import__("pyarrow").array(want))
        for tx, b in zip(h.filter(m).to_pylist(), t["block_number"].filter(m).to_pylist()):
            out[tx] = int(b)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain")
    ap.add_argument("--window", required=True)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--no-network", action="store_true")
    a = ap.parse_args(argv)
    self_check()
    art = json.loads((FE / "results" / f"undecided_pairs_{a.chain}_{a.window}.json").read_text())
    d = load(a.chain, a.workers)
    cand, cls, recs, receipts = d["cand"], d["cls"], d["recs"], d["receipts"]
    bodies = {}
    with open(FE / "data" / "transactions" / f"{a.chain}.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                x = json.loads(line)
                bodies[x["tx"]] = x
    calls = {}
    path = FE / "data" / "calls" / f"{a.chain}.jsonl"
    if path.exists():
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    x = json.loads(line)
                    calls[(x["p"][0], x["p"][1], int(x["p"][2]))] = x["v"]
    raw_list = json.loads(TOKEN_LIST.read_bytes())
    listed = {t["address"].lower() for t in raw_list["tokens"] if t.get("chainId") == CHAIN_ID[a.chain]}

    asked = [p for p in cand if cls[p] in ("unresolved", "forged")]
    blk = block_of(d["chunks"], {r["tx"] for p in asked for r in recs[p] if cls[p] == "unresolved"})
    r1, r3 = set(), set()
    for p in asked:
        o, s = p
        for r in recs[p]:
            body = bodies.get(r["tx"])
            if body is None:
                raise RuntimeError(f"no cached body for {r['tx']}")
            if body["to"] == "0x" + o and body["from"] != "0x" + o:
                r3.add(p)
            if cls[p] == "unresolved":
                b1 = blk[r["tx"]] - 1
                ds = calls.get((r["tok"], SEL_DS, b1))
                nv = calls.get((r["tok"], SEL_NONCES + "0" * 24 + o, b1))
                if permit_signed(body["input"], o, s, ds, nv):
                    r1.add(p)
    unres = {p for p in cand if cls[p] == "unresolved"}
    forged = {p for p in cand if cls[p] == "forged"}
    contradicted = forged & r3
    variants = {"old": dict(cls)}
    prim = dict(cls)
    for p in (unres & (r1 | r3)) | contradicted:
        prim[p] = "owner_caused"
    variants["primary"] = prim
    r1o = dict(cls)
    for p in unres & r1:
        r1o[p] = "owner_caused"
    variants["r1_only"] = r1o
    lst = dict(prim)
    for p, v in recs.items():
        if lst[p] == "owner_caused":
            continue
        kinds = []
        for r in v:
            if r["tok"] in listed and not r["reg"]:
                kinds.append(ra.record_kind(p[0], True, r["zero"], r["li"], r["tok"], receipts.get(r["tx"])))
            else:
                kinds.append(r["kind"])
        lst[p] = ra.pair_class(kinds)
    variants["listed"] = lst

    raw = rl.arm(cand, LIMIT)
    mine_pairs = {k: dict(Counter(v.values())) for k, v in variants.items()}
    rows = []
    for k, v in variants.items():
        for c, n in art["pairs"][k].items():
            rows.append((f"pairs.{k}.{c}", mine_pairs[k].get(c, 0), n))
        nf = rl.arm({p for p in cand if v[p] != "forged"}, LIMIT)
        oc = rl.arm({p for p in cand if v[p] == "owner_caused"}, LIMIT)
        aarm = art["loss_at_the_limit_of_ten"][k]
        for name, x in (("no_forged", nf), ("owner_caused", oc)):
            for mk, ak in (("kept", "pairs_kept"), ("entities", "entities"), ("addresses", "addresses")):
                rows.append((f"{k}.{name}.{mk}", len(x[mk]), aarm["arms"][name][ak]))
        sh = ra.shares(nf, oc)
        for key in ("pairs_differing_share", "addresses_differing_share", "entities_differing_share"):
            rows.append((f"{k}.{key}", round(sh[key], 12), round(aarm["comparison"][key], 12)))
    res = art["resolution"]
    rows += [("resolution.by_r1", len(unres & r1), res["by_r1"]),
             ("resolution.by_r3", len(unres & r3), res["by_r3"]),
             ("resolution.by_either", len(unres & (r1 | r3)), res["by_either"]),
             ("resolution.by_either_in_the_raw_output", len(unres & (r1 | r3) & raw["kept"]),
              res["by_either_in_the_raw_output"]),
             ("F1.contradicted_pairs", len(contradicted), art["F1"]["contradicted_pairs"])]
    table = [{"count": n, "rederived": m, "artefact": x, "equal": m == x} for n, m, x in rows]
    out = {"what": "independent re-derivation of the run of record of undecided_pairs.py; see header",
           "artefact": art["manifest"]["generated_utc"],
           "agreement": {"compared": len(table), "equal": sum(r["equal"] for r in table),
                         "differing": [r for r in table if not r["equal"]], "table": table}}

    if not a.no_network:
        check = [p for p in ((unres & (r1 | r3)) | contradicted) if p in raw["kept"]]
        txs = sorted({r["tx"] for p in check for r in recs[p]})
        served = confirmed = 0
        by_endpoint: Counter = Counter()
        for tx in txs:
            cached = bodies[tx]
            others = [u for u in RAW_ENDPOINTS[a.chain] if u != cached["endpoint"]]
            got = None
            for _ in range(RAW_ROUNDS):
                for url in others:
                    t = fetch_raw(url, tx)
                    time.sleep(RAW_PACE)
                    if t is not None:
                        got = (url, t)
                        break
                if got:
                    break
            if got is None:
                continue
            url, t = got
            served += 1
            by_endpoint[url] += 1
            same = (t["from"].lower() == cached["from"] and (t.get("to") or "").lower() == (cached["to"] or "")
                    and t["input"].lower() == cached["input"])
            confirmed += bool(same)
        out["raw_check"] = {"pairs": len(check), "records": sum(len(recs[p]) for p in check),
                            "transactions": len(txs), "served": served,
                            "not_served": len(txs) - served, "by_endpoint": dict(by_endpoint),
                            "identical_to_the_cache": confirmed}
    out["generated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (HERE / f"rederive_undecided_{a.chain}.json").write_text(json.dumps(out, indent=1) + "\n")
    g = out["agreement"]
    print(f"agreement: {g['equal']} of {g['compared']} counts equal", flush=True)
    bad = bool(g["differing"])
    if "raw_check" in out:
        rc = out["raw_check"]
        print(f"raw transactions: {rc['served']} of {rc['transactions']} served by another provider "
              f"({rc['records']} records), {rc['identical_to_the_cache']} identical to the cache", flush=True)
        bad = bad or rc["identical_to_the_cache"] < rc["served"] or rc["not_served"] > 0
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
