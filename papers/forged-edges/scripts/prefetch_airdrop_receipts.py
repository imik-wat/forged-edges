#!/usr/bin/env python3
"""Receipts of an E10 run, fetched ahead of the run from the endpoints of the design at once.

Purpose
-------
E10 (`scripts/airdrop_multiparticipation.py`) fetches the receipts it needs from the endpoints of
`approval_attribution.RECEIPT_ENDPOINTS`, one endpoint at a time. On Optimism the run of record
stopped at the receipt guard of design decision B5 (4,501,897 receipts needed, 300,000 allowed). On
2026-11-24 the guard of Optimism was raised to 4,600,000 and the receipts were
fetched ahead of the run, from the listed endpoints at the same time, so that the run of record reads
them from its cache (design `docs/EXPERIMENT_BREADTH.md`, addendum of 24 November on Optimism). No
rule of the analysis changes: the same transactions are asked, with the same request
(`eth_getTransactionReceipt`), the same batch sizes (`approval_attribution.receipt_batch`), the same
request function (`approval_attribution.receipt_call`) and the same reduction and checks
(`airdrop_multiparticipation.ask_receipts`), and every receipt is cached with the endpoint that served
it, in the cache line format of E10. What differs is only which endpoint serves which receipt and
in what order. The run of record asks for itself what is still missing and audits a sample from
another endpoint, as designed.

Two modes (the chain comes first, so that the memory watchdog matches the command):
`<chain> --need-list` runs the E10 analysis up to the receipts (the same code, called with the
raised guard) and writes the sorted transaction hashes it would ask for, with a record of the list
(`--out`, default `/Volumes/Crucial X9/forged_edges_runs/<chain>/airdrop/receipts_needed.txt` and
`.json` beside it); nothing is written to `results/` (the module's ROOT is pointed at a scratch
folder for the duration) and no receipt is fetched.
`<chain> --fetch` reads that list, checks it against its record, skips what the cache
(`data/receipts_airdrop/<chain>.jsonl`) holds, and fetches the rest: one thread per endpoint, one
request at a time per thread. `--connections URL=N` gives one endpoint N threads over the same
queue (added on 25 November for a trial of a second connection to the
fastest endpoint; the summary records the setting). A transaction an endpoint does not answer goes to the next endpoint
of the list that has not tried it in the current pass; after every endpoint has tried it, it goes to
the next pass, up to `approval_attribution.RECEIPT_PASSES` passes, as in E10's own fetch. Resumable;
SIGINT stops after the requests in flight and flushes the cache.

Inputs: the E10 inputs (for `--need-list`); the list and its record (for `--fetch`).
Outputs: the list and its record; cache lines; a summary JSON beside the list
(`receipts_prefetch_summary.json`); progress lines on stdout. No address is printed.
Failure modes: an existing list (refused, no overwrite); an analysis that stops at the guard or
returns before the receipts (raises); a list that differs from its record (raises); an endpoint that
answers nothing only moves its transactions to the others.
Complexity: `--need-list` as an E10 run without the receipts; `--fetch` O(n) memory for n hashes
(about 150 bytes each), time set by the endpoints.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import signal
import sys
import threading
import time
from collections import Counter, deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import approval_attribution as aa  # noqa: E402

RUNS = Path("/Volumes/Crucial X9/forged_edges_runs")
GUARD_RAISED = {"optimism": 4_600_000}     # raised on 2026-11-24
MAX_CONNECTIONS = 4                          # per endpoint; a public endpoint is shared


class NeedListWritten(Exception):
    """Raised by the replacement of E10's receipt fetch once the list is on disk."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def default_out(chain: str) -> Path:
    return RUNS / chain / "airdrop" / "receipts_needed.txt"


def write_need_list(hashes: list[str], out: Path, meta: dict) -> dict:
    """Write the hashes (one per line, in the given order) and a record beside them; atomic per
    file. Refuses an existing list. Returns the record."""
    if out.exists():
        raise FileExistsError(f"{out} exists; remove it to write a new list")
    if len(set(hashes)) != len(hashes):
        raise ValueError("the list of hashes holds duplicates")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text("".join(h + "\n" for h in hashes), encoding="ascii")
    tmp.rename(out)
    record = {**meta, "count": len(hashes), "sha256": sha256_file(out),
              "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    rec_path = out.with_suffix(".json")
    rec_path.write_text(json.dumps(record, indent=1) + "\n")
    return record


def read_need_list(out: Path) -> list[str]:
    """The list, checked against its record (count and SHA-256)."""
    record = json.loads(out.with_suffix(".json").read_text())
    if sha256_file(out) != record["sha256"]:
        raise ValueError(f"{out} differs from its record")
    hashes = [line.strip() for line in out.read_text(encoding="ascii").splitlines() if line.strip()]
    if len(hashes) != record["count"]:
        raise ValueError(f"{out}: {len(hashes)} hashes, record says {record['count']}")
    return hashes


def need_list(chain: str, guard: int, workers: int, analyse_workers: int, out: Path) -> dict:
    """Run E10's analysis up to the receipts and write the hashes it asks for."""
    import airdrop_multiparticipation as am
    if out.exists():
        raise FileExistsError(f"{out} exists; remove it to write a new list")
    holder = {}

    def dump(hashes, endpoints, call, cache_path, offline, *args, **kwargs):
        holder["record"] = write_need_list(list(hashes), out, {
            "chain": chain, "receipt_guard": guard, "endpoints": list(endpoints),
            "e10_script_sha256": am.sha256(Path(am.__file__)),
            "design_sha256": am.sha256(am.DESIGN),
            "helper_sha256": sha256_file(Path(__file__))})
        raise NeedListWritten(len(hashes))

    scratch_root = out.parent / "need_list_root"
    (scratch_root / "results").mkdir(parents=True, exist_ok=True)
    saved = am.fetch_receipts, am.ROOT
    am.fetch_receipts, am.ROOT = dump, scratch_root
    try:
        am.main([chain, "--workers", str(workers), "--analyse-workers", str(analyse_workers),
                 "--receipt-guard", str(guard)])
    except NeedListWritten:
        return holder["record"]
    finally:
        am.fetch_receipts, am.ROOT = saved
    raise RuntimeError("the E10 analysis returned before the receipts (stopped at the guard?); "
                       f"its artefact is under {scratch_root / 'results'}")


def check_connections(connections: dict | None, endpoints: list[str]) -> dict[str, int]:
    """Threads per endpoint: 1 unless `connections` says otherwise (1 to MAX_CONNECTIONS, for an
    endpoint of the list). Raises ValueError otherwise."""
    out = {u: 1 for u in endpoints}
    for url, k in (connections or {}).items():
        if url not in out:
            raise ValueError(f"{url} is not an endpoint of the list")
        if not isinstance(k, int) or isinstance(k, bool) or not 1 <= k <= MAX_CONNECTIONS:
            raise ValueError(f"connections for {url} must be 1 to {MAX_CONNECTIONS}, got {k!r}")
        out[url] = k
    return out


def parse_connections(specs: list[str] | None) -> dict[str, int]:
    """`URL=N` strings to {URL: N}; a malformed or repeated spec raises ValueError."""
    out = {}
    for spec in specs or []:
        url, sep, k = spec.rpartition("=")
        if not sep or not url or not k.isdigit():
            raise ValueError(f"--connections takes URL=N, got {spec!r}")
        if url in out:
            raise ValueError(f"{url} given twice")
        out[url] = int(k)
    return out


def prefetch(hashes: list[str], endpoints: list[str], ask, batch_of, sink,
             passes: int = aa.RECEIPT_PASSES, stop: threading.Event | None = None,
             log=print, log_every: float = 60.0, idle: float = 0.05,
             connections: dict | None = None) -> dict:
    """Fetch `hashes` from `endpoints` at once, one request at a time per thread and by default one
    thread per endpoint (`connections`: {url: threads}; the threads of an endpoint share its queue).

    `ask(batch, url)` returns {hash: reduced receipt} for the hashes the endpoint answered;
    `batch_of(url)` the receipts per request; `sink(lines)` stores cache lines (called under a
    lock). Scheduling: a thread takes first from its own queue (transactions other endpoints did
    not answer), then from the fresh ones. An unanswered transaction goes to the first endpoint of
    the list that has not tried it in this pass; when all have, to the next pass (at the end of the
    fresh ones), up to `passes` passes; then it is missing. Returns counts only."""
    n = len(endpoints)
    if n == 0 or n > 30:
        raise ValueError("between 1 and 30 endpoints")
    conn = check_connections(connections, endpoints)
    full = (1 << n) - 1
    stop = stop or threading.Event()
    lock = threading.Lock()
    fresh = deque((h, 0) for h in hashes)
    queues = [deque() for _ in endpoints]
    state = {"inflight": 0, "missing": 0}
    served, requests, asked = Counter(), Counter(), Counter()
    errors: list[BaseException] = []

    def take(e: int, k: int) -> list:
        with lock:
            items = []
            q = queues[e]
            while q and len(items) < k:
                items.append(q.popleft())
            while fresh and len(items) < k:
                h, p = fresh.popleft()
                items.append((h, 0, p))
            if items:
                state["inflight"] += 1
            return items

    def settle(e: int, items: list, answered: dict) -> None:
        with lock:
            lines = []
            for h, mask, p in items:
                if h in answered:
                    lines.append(json.dumps({"tx": h, "endpoint": endpoints[e],
                                             "receipt": answered[h]}, separators=(",", ":")))
                    continue
                mask |= 1 << e
                if mask == full:
                    if p + 1 < passes:
                        fresh.append((h, p + 1))
                    else:
                        state["missing"] += 1
                else:
                    nxt = next(i for i in range(n) if not (mask >> i) & 1)
                    queues[nxt].append((h, mask, p))
            if lines:
                sink(lines)
            served[endpoints[e]] += len(lines)
            state["inflight"] -= 1

    def finished() -> bool:
        with lock:
            return not fresh and not any(queues) and state["inflight"] == 0

    def worker(e: int) -> None:
        url, k = endpoints[e], batch_of(endpoints[e])
        try:
            while not stop.is_set():
                items = take(e, k)
                if not items:
                    if finished():
                        return
                    time.sleep(idle)
                    continue
                try:
                    got = ask([h for h, _, _ in items], url)
                except Exception:          # an endpoint failure must not lose the batch
                    got = {}
                requests[url] += 1
                asked[url] += len(items)
                settle(e, items, {h: got[h] for h, _, _ in items if h in got})
        except BaseException as exc:       # pragma: no cover (reported to the caller)
            errors.append(exc)
            stop.set()

    t0 = time.time()
    threads = [threading.Thread(target=worker, args=(e,), daemon=True)
               for e in range(n) for _ in range(conn[endpoints[e]])]
    for t in threads:
        t.start()
    last = time.time()
    while any(t.is_alive() for t in threads):
        for t in threads:
            t.join(timeout=min(1.0, log_every))
        if time.time() - last >= log_every:
            last = time.time()
            with lock:
                done = sum(served.values())
                log(f"prefetch: {done:,} of {len(hashes):,} served "
                    f"({done / max(1e-9, last - t0):.1f}/s); waiting fresh {len(fresh):,}, "
                    f"queued {[len(q) for q in queues]}, missing {state['missing']:,}; "
                    f"by endpoint {dict(served)}; asked {dict(asked)}")
    if errors:
        raise errors[0]
    with lock:
        left = len(fresh) + sum(len(q) for q in queues)
    return {"transactions": len(hashes), "served": sum(served.values()),
            "served_by_endpoint": dict(served), "requests_by_endpoint": dict(requests),
            "asked_by_endpoint": dict(asked), "missing_after_passes": state["missing"],
            "not_finished": left, "stopped": stop.is_set() and left > 0,
            "connections": conn, "seconds": round(time.time() - t0, 1)}


def fetch_mode(chain: str, out: Path, log=print, connections: dict | None = None) -> dict:
    import airdrop_multiparticipation as am
    hashes = read_need_list(out)
    record = json.loads(out.with_suffix(".json").read_text())
    endpoints = aa.RECEIPT_ENDPOINTS[chain]
    if record["endpoints"] != endpoints:
        raise ValueError("the endpoints of the design differ from those recorded with the list")
    cache_path = am.ROOT / "data" / "receipts_airdrop" / f"{chain}.jsonl"
    cache = aa.load_cache(cache_path)
    todo = [h for h in hashes if h not in cache]
    log(f"prefetch {chain}: {len(hashes):,} needed, {len(hashes) - len(todo):,} cached, "
        f"{len(todo):,} to fetch from {len(endpoints)} endpoints")
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    with cache_path.open("a", encoding="utf-8") as f:
        pending = [0]

        def sink(lines):
            f.write("".join(line + "\n" for line in lines))
            pending[0] += len(lines)
            if pending[0] >= 2000:
                f.flush()
                pending[0] = 0

        stats = prefetch(todo, endpoints, lambda b, u: am.ask_receipts(b, u, aa.receipt_call),
                         aa.receipt_batch, sink, stop=stop, log=log, connections=connections)
        f.flush()
    summary = {"chain": chain, "list_sha256": record["sha256"], "needed": len(hashes),
               "cached_before": len(hashes) - len(todo), **stats,
               "helper_sha256": sha256_file(Path(__file__)),
               "ended_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (out.parent / "receipts_prefetch_summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("chain", choices=sorted(GUARD_RAISED))
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--need-list", action="store_true")
    mode.add_argument("--fetch", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--analyse-workers", type=int, default=1)
    ap.add_argument("--connections", action="append", default=None, metavar="URL=N",
                    help=f"threads for one endpoint of the list (1 to {MAX_CONNECTIONS}; default 1)")
    a = ap.parse_args(argv)
    try:
        connections = parse_connections(a.connections)
    except ValueError as exc:
        ap.error(str(exc))
    if connections and a.need_list:
        ap.error("--connections applies to --fetch only")
    out = a.out or default_out(a.chain)
    if a.need_list:
        rec = need_list(a.chain, GUARD_RAISED[a.chain], a.workers, a.analyse_workers, out)
        print(f"{a.chain}: {rec['count']:,} transactions in {out}")
        return 0
    s = fetch_mode(a.chain, out, connections=connections)
    print(f"{a.chain}: served {s['served']:,} of {s['transactions']:,}; missing after passes "
          f"{s['missing_after_passes']:,}; not finished {s['not_finished']:,}")
    return 0 if not s["not_finished"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
