#!/usr/bin/env python3
"""Every Approval record of the candidate pairs with its token and transaction sender (E19).

Purpose
-------
E19 (`docs/EXPERIMENT_CONTROLS.md`) matches control pairs on token, event and sender. The released
lists hold none of the three. This script reads every ERC-20-form Approval record of every candidate
pair again, adds the sender of its transaction, and writes a pseudonymised companion list.

Steps (one process each, small batches; resident memory above `--max-gb` stops the step)
----------------------------------------------------------------------------------------
``scan``     One pass over the Approval logs. Writes `<work dir>/<chain>_records.parquet`: pair (its
             index in the frame of `pair_frame.py`), token, class bit of the record
             (`edge_provenance.class_masks`), zero value or not, transaction, block, log index. Every candidate pair must
             have a record, and the OR of the class bits of a pair must equal the released
             `record_forms` (frame column).
``senders``  `from` of every transaction. First from the caches on disk (`data/receipts`,
             `data/transactions`, `data/receipts_airdrop`), then from HyperSync by hash, in queries
             over the block range of a batch of hashes, repeated until that range is exhausted. The
             block of each answer must equal the block of the log. Resumable: one part file per batch.
             Then 200 HyperSync answers are asked again from public endpoints; one difference raises.
             Writes `<work dir>/<chain>_senders.parquet` (tx, sender, source).
``export``   `<out dir>/pairs_<chain>_records.csv.gz` and `.json`: one row per distinct (owner,
             spender, token, sender, registry token, zero value) with the number of records, sorted,
             with keyed pseudonyms. No sender may be missing; every record of a forged pair must be a
             zero-value registry record sent by the named spender; the output is scanned for addresses.

Pseudonyms: owner, spender and sender as in the main lists (`export_pairs.pseudonym`); a token is
`t_` + the first 20 hex characters of HMAC-SHA256(key, chain + ":token:" + lower-case address).

Inputs: the frame cache, the Approval logs, the caches above, the release key;
HYPERSYNC_BEARER_TOKEN (`senders`, never printed). Network: `senders` only.
Failure modes: RecordsError for any check above; MemoryError above the limit.
Complexity: O(log rows) for `scan`, O(records) otherwise.
Limitations: a sender is the account that signed the transaction; for a relayed or bundled
transaction it is not the account that asked for it.
Dependencies: numpy, pyarrow; hypersync (`senders`); the scripts named above.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import gc
import gzip
import hashlib
import hmac
import io
import json
import os
import pickle
import random
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import edge_provenance as ep  # noqa: E402
import export_pairs as xp  # noqa: E402
import pair_frame as pf  # noqa: E402
import reference_checks as rc  # noqa: E402
import self_authorization as sa  # noqa: E402
import undecided_pairs as up  # noqa: E402

CHAINS = ("arbitrum-one", "optimism", "base")
WORK_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/pair_records")
DATA_DIR = HERE.parent / "data"
SENDER_CACHES = ("receipts", "transactions", "receipts_airdrop")
SCAN_COLUMNS = ["log_index", "transaction_hash", "block_number", "address", "data", "topic1", "topic2"]
BATCH_ROWS = 200_000
HASHES_PER_QUERY = 5_000
AUDIT_SAMPLE, AUDIT_SEED = 200, 20261216
MAX_GB = 8.0
HEADER = ("owner", "spender", "token_id", "tx_sender_id", "registry", "zero", "records")
FROM_RE = re.compile(r'"from":"(0x[0-9a-fA-F]{40})"')
ENDPOINTS = {**up.TX_ENDPOINTS, "base": rc.BASE_TX_ENDPOINTS}


class RecordsError(RuntimeError):
    """A check failed; the step writes nothing further."""


# ================================================================================================
# Helpers
# ================================================================================================
def resident_gb() -> float:
    r = subprocess.run(["ps", "-o", "rss=", "-p", str(os.getpid())], capture_output=True, text=True)
    return int(r.stdout) / 1048576


def check_memory(limit_gb: float, where: str) -> float:
    gb = resident_gb()
    if gb > limit_gb:
        raise MemoryError(f"{where}: {gb:.1f} GB resident, limit {limit_gb}")
    return gb


def load_frame(chain: str, frame_dir: Path = pf.FRAME_DIR) -> tuple[dict, str]:
    """The cached frame and its SHA-256, checked against the sidecar. Never rebuilt here."""
    path = Path(frame_dir) / (pf.stem(chain, "dune", chain in rc.E11_CHAINS) + ".pkl")
    digest = pf.sha256_file(path)
    if digest != json.loads(path.with_suffix(".json").read_text())["sha256"]:
        raise RecordsError(f"{path.name} differs from its record")
    with open(path, "rb") as fh:
        return pickle.load(fh), digest


def pair_keys(node_matrix: np.ndarray, o: np.ndarray, s: np.ndarray) -> np.ndarray:
    m = np.ascontiguousarray(np.concatenate([node_matrix[o], node_matrix[s]], axis=1))
    return m.view("V40").ravel()


def token_pseudonym(key: bytes, chain: str, address: str) -> str:
    msg = f"{chain}:token:{address.lower()}".encode()
    return "t_" + hmac.new(key, msg, hashlib.sha256).hexdigest()[:20]


def batch_records(batch, keys: np.ndarray, order: np.ndarray, sets):
    """The ERC-20-form records of one batch whose (owner, spender) is in `keys` (sorted); `order`
    gives the frame index of each key. None if there is none."""
    import pyarrow as pa
    import pyarrow.compute as pc

    batch = batch.filter(pc.and_(pc.equal(pc.utf8_length(batch["data"]), sa.ERC20_DATA_HEXLEN),
                                 pc.and_(pc.is_valid(batch["topic1"]), pc.is_valid(batch["topic2"]))))
    if not batch.num_rows:
        return None
    owner, _ = ep.topic_addresses(batch["topic1"])
    spender, _ = ep.topic_addresses(batch["topic2"])
    q = np.ascontiguousarray(np.concatenate([owner, spender], axis=1)).view("V40").ravel()
    pos = np.searchsorted(keys, q)
    pos[pos == len(keys)] = 0
    hit = np.flatnonzero(keys[pos] == q)
    if not len(hit):
        return None
    b = batch.take(pa.array(hit))
    token = pc.utf8_lower(b["address"])
    flags = [pc.is_in(token, value_set=v).to_numpy(zero_copy_only=False) for v in sets]
    zero = pc.equal(b["data"], sa.ZERO_DATA).to_numpy(zero_copy_only=False)
    mask = ep.class_masks(*flags, zero)
    return pa.table({"pair": order[pos[hit]].astype(np.int32), "token": token,
                     "form": np.asarray(mask, np.uint8), "zero": zero, "tx": pc.utf8_lower(b["transaction_hash"]),
                     "block": b["block_number"], "log_index": b["log_index"]})


# ================================================================================================
# scan
# ================================================================================================
def chunk_logs(chunk: Path) -> Path | None:
    """`logs.parquet` of a completed chunk, or None if the chunk holds no Approval log. The pull
    writes no log file for such a chunk; its `_SOURCE.json` must then state zero rows, and a missing
    file without that statement raises RecordsError."""
    logs = Path(chunk) / "logs.parquet"
    if logs.is_file():
        return logs
    src = Path(chunk) / "_SOURCE.json"
    if src.is_file() and json.loads(src.read_text()).get("rows") == 0:
        return None
    raise RecordsError(f"{Path(chunk).name}: no logs.parquet and no record of an empty chunk")


def scan(chain: str, work: Path, approvals: Path, token_results: Path, max_gb: float,
         log=print) -> dict:
    import pyarrow as pa
    import pyarrow.parquet as pq

    pa.set_cpu_count(4)
    pa.set_io_thread_count(2)
    pa.set_memory_pool(pa.system_memory_pool())
    t0 = time.time()
    frame, frame_sha = load_frame(chain)
    k = pair_keys(np.asarray(frame["node_matrix"]), frame["o_ids"], frame["s_ids"])
    want = np.asarray(frame["columns"]["record_forms"]).astype(np.int64)
    window = frame["window"]
    del frame
    gc.collect()
    order = np.argsort(k)
    keys = k[order]
    n = len(k)
    del k
    sets = [pa.array(sorted(x), pa.string()) for x in ep.load_token_sets(chain, token_results)]
    chunks = [c for c in sorted(Path(approvals).glob("chunk_*")) if (c / "_DONE").exists()]
    if not chunks or int(chunks[0].name.split("_")[1]) != window[0] \
            or int(chunks[-1].name.split("_")[2]) != window[1]:
        raise RecordsError(f"{chain}: the chunks on disk do not span the window {window}")
    out = work / f"{chain}_records.parquet"
    tmp = out.with_name(out.name + ".tmp")
    got, rows, peak, writer = np.zeros(n, np.int64), 0, 0.0, None
    for i, c in enumerate(chunks):
        logs = chunk_logs(c)
        if logs is None:
            log(f"{chain}: {c.name} holds no Approval log")
            continue
        for b in pq.ParquetFile(logs).iter_batches(BATCH_ROWS, columns=SCAN_COLUMNS):
            t = batch_records(b, keys, order, sets)
            if t is None:
                continue
            np.bitwise_or.at(got, t["pair"].to_numpy(), t["form"].to_numpy().astype(np.int64))
            writer = writer or pq.ParquetWriter(tmp, t.schema, compression="zstd")
            writer.write_table(t)
            rows += t.num_rows
        peak = max(peak, check_memory(max_gb, f"{chain} chunk {i}"))
        if i % 25 == 0:
            log(f"{chain}: chunk {i + 1} of {len(chunks)}, {rows:,} records, {peak:.1f} GB, "
                f"{time.time() - t0:.0f}s")
    if writer is None:
        raise RecordsError(f"{chain}: no record found")
    writer.close()
    if (got == 0).any() or not np.array_equal(got, want):
        raise RecordsError(f"{chain}: {int((got != want).sum()):,} pairs whose record forms differ "
                           f"from the released column")
    os.replace(tmp, out)
    rec = {"chain": chain, "window": window, "pairs": n, "records": rows, "chunks": len(chunks),
           "frame_sha256": frame_sha, "sha256": file_sha(out), "peak_gb": round(peak, 1),
           "seconds": round(time.time() - t0)}
    out.with_suffix(".json").write_text(json.dumps(rec, indent=1) + "\n")
    log(f"{chain}: {rows:,} records of {n:,} pairs, every form as released")
    return rec


def file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# ================================================================================================
# senders
# ================================================================================================
def cached_senders(path: Path, index: dict, sender: list) -> int:
    """Fill `sender` (by position of the transaction in `index`) from one JSON-lines cache whose
    lines start with {"tx":"0x..."; returns how many were added. A cached sender that differs from
    one already known raises."""
    n = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.startswith('{"tx":"0x'):
                raise RecordsError(f"{path.name}: a line of another form")
            i = index.get(line[7:73])
            if i is None:
                continue
            m = FROM_RE.search(line, 73)
            if m is None:
                raise RecordsError(f"{path.name}: a transaction without a sender")
            a = m.group(1).lower()
            if sender[i] is None:
                sender[i] = a
                n += 1
            elif sender[i] != a:
                raise RecordsError(f"{path.name}: two senders for one transaction")
    return n


async def ask_hypersync(client, hashes: list[str], lo: int, hi: int) -> dict[str, tuple[str, int]]:
    """{hash: (sender, block)} for the hashes found in blocks [lo, hi). Repeats from `next_block`
    until the range is exhausted (an answer may stop early and hold no row)."""
    from hypersync import (FieldSelection, Query, StreamConfig, TransactionField,
                           TransactionSelection)
    fields = FieldSelection(transaction=[TransactionField.HASH, TransactionField.FROM,
                                         TransactionField.BLOCK_NUMBER])
    out, cur = {}, lo
    while cur < hi:
        q = Query(from_block=cur, to_block=hi, field_selection=fields,
                  transactions=[TransactionSelection(hash=hashes)])
        res = await client.collect_arrow(q, StreamConfig())
        t = res.data.transactions
        if t is not None and t.num_rows:
            for h, a, b in zip(t["hash"].to_pylist(), t["from"].to_pylist(),
                               t["block_number"].to_pylist()):
                out[as_hex(h)] = (as_hex(a), int(b))
        if res.next_block is None or res.next_block <= cur:
            raise RecordsError(f"no progress at block {cur}")
        cur = res.next_block
    return out


def as_hex(x) -> str:
    return "0x" + bytes(x).hex() if isinstance(x, (bytes, bytearray, memoryview)) else str(x).lower()


def check_answers(got: dict, want: dict[str, int]) -> None:
    """Every hash asked for, nothing else, each in the block of its log."""
    if set(got) != set(want):
        raise RecordsError(f"{len(set(want) - set(got)):,} transactions without an answer, "
                           f"{len(set(got) - set(want)):,} not asked for")
    wrong = sum(got[h][1] != b for h, b in want.items())
    if wrong:
        raise RecordsError(f"{wrong:,} transactions in another block than their log")


def audit(chain: str, known: dict[str, str], call=up.rpc_call, sample: int = AUDIT_SAMPLE) -> dict:
    """Ask a fixed sample of HyperSync's senders again from the public endpoints of the chain."""
    picked = random.Random(AUDIT_SEED).sample(sorted(known), min(sample, len(known)))
    have, _ = up.fetch_transactions(picked, ENDPOINTS[chain], call, {}, log=lambda *_: None)
    wrong = sum(have[h]["from"] != known[h] for h in have)
    if wrong:
        raise RecordsError(f"{chain}: {wrong} of {len(have)} audited senders differ")
    if len(have) < 0.9 * len(picked):
        raise RecordsError(f"{chain}: only {len(have)} of {len(picked)} audits answered")
    return {"sampled": len(picked), "checked": len(have), "contradicted": 0}


def senders(chain: str, work: Path, max_gb: float, log=print) -> dict:
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.parquet as pq

    t0 = time.time()
    t = pq.read_table(work / f"{chain}_records.parquet", columns=["tx", "block"])
    d = t["tx"].combine_chunks().dictionary_encode()
    tx = d.dictionary.to_pylist()
    block = np.zeros(len(tx), np.int64)
    block[d.indices.to_numpy()] = t["block"].to_numpy()
    del t, d
    index = {h: i for i, h in enumerate(tx)}
    sender: list = [None] * len(tx)
    source = np.full(len(tx), "", dtype=object)
    by_source = {}
    for name in SENDER_CACHES:
        path = DATA_DIR / name / f"{chain}.jsonl"
        if path.exists():
            before = [x is not None for x in sender]
            by_source[name] = cached_senders(path, index, sender)
            for i, (b, x) in enumerate(zip(before, sender)):
                if not b and x is not None:
                    source[i] = name
            log(f"{chain}: {by_source[name]:,} senders from {name}, "
                f"{check_memory(max_gb, name):.1f} GB")
    parts = work / f"{chain}_sender_parts"
    parts.mkdir(parents=True, exist_ok=True)
    todo = np.asarray([i for i, x in enumerate(sender) if x is None], np.int64)
    todo = todo[np.argsort(block[todo], kind="stable")]
    if len(todo):
        sys.path.insert(0, str(xp.REPO / "analysis"))
        from src.fetch_hypersync_tx import make_client

        async def pull():
            client = make_client(chain)
            for j in range(0, len(todo), HASHES_PER_QUERY):
                ids = todo[j:j + HASHES_PER_QUERY]
                want = {tx[i]: int(block[i]) for i in ids}
                name = hashlib.sha256("".join(want).encode()).hexdigest()[:16]
                path = parts / f"{name}.json"
                if path.exists():
                    got = {h: tuple(v) for h, v in json.loads(path.read_text()).items()}
                else:
                    got = await ask_hypersync(client, list(want), min(want.values()),
                                              max(want.values()) + 1)
                check_answers(got, want)
                if not path.exists():
                    tmp = path.with_suffix(".tmp")
                    tmp.write_text(json.dumps(got))
                    os.replace(tmp, path)
                for h, (a, _) in got.items():
                    sender[index[h]] = a
                source[ids] = "hypersync"
                if (j // HASHES_PER_QUERY) % 10 == 0:
                    log(f"{chain}: {min(j + HASHES_PER_QUERY, len(todo)):,} of {len(todo):,} from "
                        f"HyperSync, {check_memory(max_gb, 'senders'):.1f} GB, {time.time() - t0:.0f}s")
        asyncio.run(pull())
    by_source["hypersync"] = int(len(todo))
    if any(x is None for x in sender):
        raise RecordsError(f"{chain}: a transaction without a sender")
    aud = audit(chain, {tx[i]: sender[i] for i in todo.tolist()}) if len(todo) else None
    out = work / f"{chain}_senders.parquet"
    tmp = out.with_name(out.name + ".tmp")
    pq.write_table(pa.table({"tx": tx, "sender": sender, "source": source.tolist()}), tmp,
                   compression="zstd")
    os.replace(tmp, out)
    rec = {"chain": chain, "transactions": len(tx), "by_source": by_source, "audit": aud,
           "records_sha256": json.loads((work / f"{chain}_records.json").read_text())["sha256"],
           "sha256": file_sha(out), "seconds": round(time.time() - t0)}
    out.with_suffix(".json").write_text(json.dumps(rec, indent=1) + "\n")
    log(f"{chain}: senders {by_source}, audit {aud}")
    return rec


# ================================================================================================
# export
# ================================================================================================
def grouped_rows(pair, token, sender, registry, zero, o_ps, s_ps, tok_ps, sen_ps) -> list[tuple]:
    """Distinct (owner, spender, token, sender, registry, zero) with the number of records, as
    pseudonyms, sorted. The first five arguments are codes or flags per record; `o_ps` and `s_ps`
    give the pseudonyms of a pair, `tok_ps` and `sen_ps` those of a token and a sender code."""
    k = np.stack([np.asarray(x, np.int64) for x in (pair, token, sender, registry, zero)], axis=1)
    u, c = np.unique(k, axis=0, return_counts=True)
    return sorted((o_ps[p], s_ps[p], tok_ps[t], sen_ps[a], r, z, int(n))
                  for (p, t, a, r, z), n in zip(u.tolist(), c.tolist()))


def export(chain: str, work: Path, out_dir: Path, key_path: Path, max_gb: float, log=print) -> dict:
    import pyarrow.parquet as pq

    xp.forbid_network()
    key = xp.load_or_create_key(Path(key_path), create=False)
    frame, frame_sha = load_frame(chain)
    recs = {k: json.loads((work / f"{chain}_{k}.json").read_text()) for k in ("records", "senders")}
    for k, r in recs.items():
        if file_sha(work / f"{chain}_{k}.parquet") != r["sha256"]:
            raise RecordsError(f"{chain}: the {k} differ from their record")
    if recs["records"]["frame_sha256"] != frame_sha \
            or recs["senders"]["records_sha256"] != recs["records"]["sha256"]:
        raise RecordsError(f"{chain}: the steps used different inputs")
    s = pq.read_table(work / f"{chain}_senders.parquet", columns=["tx", "sender"])
    tx_pos = {h: i for i, h in enumerate(s["tx"].to_pylist())}
    sd = s["sender"].combine_chunks().dictionary_encode()
    tx_sender, sender_names = sd.indices.to_numpy(), sd.dictionary.to_pylist()
    del s, sd
    t = pq.read_table(work / f"{chain}_records.parquet", columns=["pair", "token", "form", "zero",
                                                                        "tx"])
    zero = t["zero"].to_numpy()
    pair, form = t["pair"].to_numpy(), t["form"].to_numpy()
    td = t["token"].combine_chunks().dictionary_encode()
    token, tokens = td.indices.to_numpy(), td.dictionary.to_pylist()
    xd = t["tx"].combine_chunks().dictionary_encode()
    sender = tx_sender[np.asarray([tx_pos[h] for h in xd.dictionary.to_pylist()], np.int64)
                       ][xd.indices.to_numpy()]
    del t, td, xd, tx_pos
    check_memory(max_gb, "export")
    registry = np.isin(form, (ep.A, ep.Z))
    o, sp = frame["o_ids"], frame["s_ids"]
    names = [a.lower() for a in frame["nodes"]]
    forged = np.asarray(frame["columns"]["class"]) == rc.FORGED
    f = np.flatnonzero(forged[pair])
    if not (form[f] == ep.Z).all() \
            or any(names[sp[pair[i]]] != sender_names[sender[i]] for i in f.tolist()):
        raise RecordsError(f"{chain}: a forged pair has a record that its spender did not send, or "
                           f"that is not a zero-value registry record")
    pseudo = xp.pseudonymise(key, chain, names)
    tok_ps = [token_pseudonym(key, chain, a) for a in tokens]
    sen_ps = xp.pseudonymise(key, chain, sender_names)
    if len(set(tok_ps)) != len(tokens):
        raise RecordsError("token pseudonym collision")
    rows = grouped_rows(pair, token, sender, registry, zero, [pseudo[i] for i in o.tolist()],
                        [pseudo[i] for i in sp.tolist()], tok_ps, sen_ps)
    if sum(r[-1] for r in rows) != len(pair) or len({r[:2] for r in rows}) != len(o):
        raise RecordsError(f"{chain}: the rows do not hold every record or every pair")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(HEADER)
    w.writerows(rows)
    text = buf.getvalue()
    xp.assert_no_leak(text, {a[2:] for a in names} | {a[2:] for a in sender_names}
                      | {a[2:] for a in tokens})
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as g:
        g.write(text.encode("ascii"))
    payload = raw.getvalue()
    main_meta = json.loads((out_dir / f"pairs_{chain}.json").read_text())
    if len(o) != main_meta["rows"]:
        raise RecordsError(f"{chain}: the main list has another number of pairs")
    name = f"pairs_{chain}_records"
    meta = {"chain": chain, "window": frame["window"], "file": name + ".csv.gz",
            "sha256": hashlib.sha256(payload).hexdigest(), "rows": len(rows),
            "records": int(len(pair)), "pairs": int(len(o)), "tokens": len(tokens),
            "transaction_senders": len(sender_names),
            "main_list": {"file": main_meta["file"], "sha256": main_meta["sha256"]},
            "order": "rows sorted by every column from left to right",
            "columns": {
                "owner": "pseudonym of the owner named by the records, as in the main list",
                "spender": "pseudonym of the spender named by the records, as in the main list",
                "token_id": "pseudonym of the token contract: t_ + first 20 hex characters of "
                            "HMAC-SHA256(key, chain + ':token:' + lower-case 0x address)",
                "tx_sender_id": "pseudonym of the sender of the transaction, same rule as owner",
                "registry": "1 if the token is a registry token",
                "zero": "1 if the records have the value zero",
                "records": "number of Approval records with these six values"},
            "senders": {"by_source": recs["senders"]["by_source"],
                        "transactions": recs["senders"]["transactions"],
                        "audit": recs["senders"]["audit"]},
            "checks": {"record_forms_equal_the_main_list": True,
                       "forged_records_sent_by_the_named_spender": int(len(f))},
            "code_sha256": {"pair_records.py": pf.sha256_file(HERE / "pair_records.py")}}
    (out_dir / meta["file"]).write_bytes(payload)
    (out_dir / f"{name}.json").write_text(json.dumps(meta, indent=1) + "\n")
    log(f"{chain}: {len(rows):,} rows, {len(payload) / 1e6:.1f} MB -> {meta['file']}")
    return meta


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("step", choices=("scan", "senders", "export"))
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--work-dir", default=str(WORK_DIR))
    ap.add_argument("--approvals-dir", default=str(sa.DEFAULT_APPROVALS))
    ap.add_argument("--token-results-dir", default=str(xp.REPO / "results"))
    ap.add_argument("--out-dir", default=str(rc.PAIRS_DIR))
    ap.add_argument("--key", default=str(xp.DEFAULT_KEY))
    ap.add_argument("--max-gb", type=float, default=MAX_GB)
    a = ap.parse_args(argv)
    work = Path(a.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    def log(m):
        print(m, flush=True)
    if a.step == "scan":
        scan(a.chain, work, Path(a.approvals_dir) / a.chain, Path(a.token_results_dir), a.max_gb, log)
    elif a.step == "senders":
        senders(a.chain, work, a.max_gb, log)
    else:
        export(a.chain, work, Path(a.out_dir), Path(a.key), a.max_gb, log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
