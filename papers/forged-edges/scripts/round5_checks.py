"""E16: further checks (docs/EXPERIMENT_ROUND5_CHECKS.md).

Purpose: five post hoc parts on data already held, each written to its own result file
`results/e16_<part>_<chain>_w<first>-<last>.json`:
  prefix       E15 with trailing calldata ignored (design section 3), on the E15 pull of record;
  rows         the restricted arms E_minus, E and V_sent_registry beside the four filters, with the
               counts of `defence_baselines.py` (section 4; Arbitrum One and Optimism);
  types        transaction types of the owner-sent records of a seeded sample of pairs (section 5);
  designators  code of the owners and spenders of forged records at the end of blocks b-1 and b of
               each record (section 6);
  registry     proxy slots at the last block of the window, and upgrade events over the window by
               one HyperSync log query (section 7 (a), (b)). The checklist reading of section 7 (c)
               is not done by this script.

Inputs: the frames of pair_frame.py (checked against the artefacts of record), the E15 pull of
record (`two_sided.load_pull`, SHA-256 checked there), the E15 results of record, the filter
artefacts `results/defence_baselines_*.json`, the account-kind cache and the exchange list of E15.
Network: JSON-RPC batches through `account_status._default_call` (injectable as `call`), HyperSync
through `src.fetch_hypersync_tx.make_client` (injectable as `client`).

Failure modes are loud: a recomputed count of record that differs, an answer that contradicts the
cache, more than 1% unanswered requests, a proxy slot that cannot be read, or a HyperSync query
without forward progress raise E16Error (or RuntimeError for HyperSync).

Usage: round5_checks.py <part> <chain> [--of-record] [--results-dir DIR]
Operational parameters (design section 9 records any change): batch size 100 (fewer for the
endpoints of BATCH_BY_URL), endpoint order as listed in ENDPOINTS, seed 16, sample size 1,000.
Change of 6 Dec 2026 (design section 9, change 1): mainnet.optimism.io answers no batch of more
than ten calls and optimism.drpc.org no batch of more than one, so the first Optimism run of part 3
aborted with every read unanswered; these two endpoints now get batches of 10 and 1.
Change 2 (same day): the second Optimism run of part 3 aborted with 32 of 1,022 reads unanswered,
each of which a single later read answered; `ask` now makes up to three passes over the endpoint
list, ten seconds apart, while reads stay unanswered. The 1% rule is unchanged.
Change 5 (same day): the first run of part 4 on Arbitrum One stalled: the endpoint of record refused
about a quarter of the calls of each batch of 100 under a compute limit per second, and the
fallback serves no historical state. Measured paces at which every call was answered:
blastapi 25 calls per batch and 0.25 s between batches, mainnet.base.org 20 and 1.2 s (limit of 25
calls per second), mainnet.optimism.io 10 and 0.1 s (BATCH_BY_URL, PAUSE_BY_URL).
Change 6 (same day): the first Optimism run of part 4 (229,802 reads) was stopped after three and a
half hours: optimism.drpc.org refused every call under its public rate limit, so each read left
unanswered by mainnet.optimism.io waited through the retries there, one call at a time. Part 4
on Optimism asks mainnet.optimism.io only (DESIGNATOR_ENDPOINTS), in the passes of change 2.
Change 7 (same day): that run was stopped after nearly four hours: mainnet.optimism.io answered
calls of a batch with error -32016 (requests per second of the IP exceeded), and its sustained
rate fell to about nine answered calls per second; no other public endpoint tried serves the
historical state without a token. `ask` now sends the calls of a batch refused for rate again
after RATE_PAUSE_S, up to RATE_RESENDS times; mainnet.optimism.io gets batches of 10 half a second
apart (one second for the first 5,100 answers, which gave about 5.5 answered calls per second); part 4 stores each answer as it arrives (DESIGNATOR_CACHE) and a restarted run reuses the
stored answers, since the code of an account at a past block does not change. A progress line
goes to standard error every PROGRESS_EVERY batches.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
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

DESIGN = ROOT / "docs" / "EXPERIMENT_ROUND5_CHECKS.md"
CHAINS = ("arbitrum-one", "optimism", "base")
E8_CHAINS = ("arbitrum-one", "optimism")
PARTS = ("prefix", "rows", "types", "designators", "registry")
BATCH = 100
BATCH_BY_URL = {"https://mainnet.optimism.io": 10, "https://optimism.drpc.org": 1,
                "https://arbitrum-one.public.blastapi.io": 25,     # change 5
                "https://mainnet.base.org": 20}                     # change 5
PAUSE_BY_URL = {"https://mainnet.optimism.io": 0.5,                 # change 7 (0.1 under change 5)
                "https://arbitrum-one.public.blastapi.io": 0.25,
                "https://mainnet.base.org": 1.2}
ROUNDS, ROUND_PAUSE_S = 3, 10.0              # design section 9, change 2
RATE_LIMIT_CODES = frozenset({-32016, -32005, 429})   # change 7: a call refused for rate
RATE_RESENDS, RATE_PAUSE_S = 6, 5.0
PROGRESS_EVERY = 500
DESIGNATOR_CACHE = Path("/Volumes/Crucial X9/forged_edges_runs/e16/cache")   # change 7
SEED = 16
SAMPLE = 1000
MAX_UNANSWERED = 0.01
ORDINARY_TYPES = frozenset({"0x0", "0x1", "0x2", "0x4"})
NITRO_GENESIS = 22_207_818                      # first block of Arbitrum Nitro (design section 5)
DESIGNATOR_PREFIX, DESIGNATOR_BYTES = "ef0100", 23
ENDPOINTS = {                                  # design section 6: historical state first
    "arbitrum-one": ["https://arbitrum-one.public.blastapi.io", "https://arb1.arbitrum.io/rpc"],
    "optimism": ["https://mainnet.optimism.io", "https://optimism.drpc.org"],
    "base": ["https://mainnet.base.org", "https://base-mainnet.public.blastapi.io",
             "https://base.drpc.org"]}
DESIGNATOR_ENDPOINTS = {**ENDPOINTS,              # design section 9, change 6
                        "optimism": ["https://mainnet.optimism.io"]}
FILTERS = ("strict", "no_zero_records", "state_change", "state_consistent")
ROW_KEYS = ("forged_pairs_kept", "forged_pairs_in_its_output", "owner_caused_pairs_removed",
            "owner_caused_pairs_of_the_raw_output_missing_from_its_output")


class E16Error(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def keccak(data: bytes) -> str:
    from Crypto.Hash import keccak as _k
    return "0x" + _k.new(digest_bits=256, data=data).hexdigest()


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Wilson score interval of k successes in n trials; (0, 0) for n = 0. Pure."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    lo = 0.0 if k == 0 else max(0.0, c - h)
    hi = 1.0 if k == n else min(1.0, c + h)
    return lo, hi


# ================================================================================================
# JSON-RPC
# ================================================================================================
def rate_limited(r) -> bool:
    """Whether one answer is a refusal for rate (change 7). Pure."""
    e = r.get("error") if isinstance(r, dict) else None
    if not isinstance(e, dict):
        return False
    msg = str(e.get("message", "")).lower()
    return e.get("code") in RATE_LIMIT_CODES or "rate limit" in msg or "per second" in msg


def ask(calls: list[dict], urls: list[str], call, rounds: int = ROUNDS, pause: float = ROUND_PAUSE_S,
        sleep=None, progress=None) -> dict:
    """Send the calls in batches of BATCH (BATCH_BY_URL for some endpoints), each unanswered call
    again to the next endpoint; repeat the pass over the endpoints up to `rounds` times, with
    `pause` seconds between passes, while calls stay unanswered. Calls of a batch refused for rate
    are sent again after RATE_PAUSE_S, up to RATE_RESENDS times (change 7). `progress(text)`, if
    given, is called every PROGRESS_EVERY batches. Returns {id: result} for the calls answered
    without an error. Pure apart from `call`, `sleep` and `progress`."""
    sleep = sleep or time.sleep           # looked up at call time
    got: dict = {}
    todo = list(calls)
    batches = 0
    for k in range(rounds):
        if k:
            sleep(pause)
        for url in urls:
            rest = [c for c in todo if c["id"] not in got]
            size = BATCH_BY_URL.get(url, BATCH)
            wait = PAUSE_BY_URL.get(url, 0.0)
            for i in range(0, len(rest), size):
                chunk = rest[i:i + size]
                for j in range(RATE_RESENDS + 1):
                    limited = set()
                    for r in call(chunk, url) or []:
                        if isinstance(r, dict) and "error" not in r and r.get("result") is not None:
                            got[r["id"]] = r["result"]
                        elif rate_limited(r):
                            limited.add(r.get("id"))
                    if wait:
                        sleep(wait)
                    chunk = [c for c in chunk if c["id"] in limited and c["id"] not in got]
                    if not chunk or j == RATE_RESENDS:
                        break
                    sleep(RATE_PAUSE_S)
                batches += 1
                if progress and batches % PROGRESS_EVERY == 0:
                    progress(f"pass {k + 1} {url}: {len(got)} of {len(todo)} answered")
            if len(got) == len(todo):
                break
        if len(got) == len(todo):
            break
    return got


def check_unanswered(asked: int, answered: int, what: str) -> None:
    if asked and (asked - answered) / asked > MAX_UNANSWERED:
        raise E16Error(f"{what}: {asked - answered} of {asked} unanswered (over 1%)")


# ================================================================================================
# Part 1: E15 with trailing calldata ignored
# ================================================================================================
def truncate_inputs(transactions: list[dict]) -> tuple[list[dict], int]:
    """Copies of the transactions whose input is longer than the call and starts with the
    selector, cut to the call; and how many were cut. Pure."""
    import two_sided as ts
    out, cut = [], 0
    sel = bytes.fromhex(ts.SELECTOR[2:])
    for tx in transactions:
        inp = tx["input"]
        raw = bytes.fromhex(ts.hexstr(inp)[2:]) if not isinstance(inp, (bytes, bytearray)) else bytes(inp)
        if len(raw) > ts.INPUT_BYTES and raw[:4] == sel:
            tx = {**tx, "input": raw[:ts.INPUT_BYTES]}
            cut += 1
        out.append(tx)
    return out, cut


def prefix_part(chain: str, frame: dict, transactions: list[dict], logs: list[dict],
                registry: set[str], kinds: dict, exchanges: set[str], active: str,
                record: dict) -> dict:
    """Design section 3. `record` is the E15 result of record; its counts must be reproduced
    first. Pure."""
    import reference_checks as rc
    import self_authorization as sa
    import two_sided as ts
    d_rec = ts.drawing(transactions, logs, registry)
    rec_run = ts.run(chain, frame, d_rec["_pairs"], kinds, exchanges, active)
    for key, a, b in (("transactions", d_rec["transactions"], record["data"]["transactions"]),
                      ("by_reason", d_rec["by_reason"], record["data"]["by_reason"]),
                      ("drawing_pairs", d_rec["drawing_pairs"], record["data"]["drawing_pairs"]),
                      ("two_sided", rec_run["two_sided"], record["two_sided"]),
                      ("set_n", rec_run["set_n"], record["set_n"])):
        if json.loads(json.dumps(a, default=int)) != b:
            raise E16Error(f"E15 of record not reproduced: {key}")
    cut_tx, cut = truncate_inputs(transactions)
    d_var = ts.drawing(cut_tx, logs, registry)
    var = ts.run(chain, frame, d_var["_pairs"], kinds, exchanges, active)
    var["data"] = {k: v for k, v in d_var.items() if not k.startswith("_")}
    var["data"]["inputs_cut_to_the_call"] = cut
    m_rec = ts.two_sided_mask(frame, d_rec["_pairs"])
    m_var = ts.two_sided_mask(frame, d_var["_pairs"])
    if (m_rec & ~m_var).any():
        raise E16Error("the variant lost a pair of the E15 arm")
    h = rc.outputs(frame, {"e15": m_rec, "variant": m_var})
    var["against_e15_of_record"] = sa.compare(h["e15"], h["variant"], frame["n_nodes"])
    var["pairs_added_to_the_e15_arm"] = int((m_var & ~m_rec).sum())
    return var


# ================================================================================================
# Part 2: restricted arms beside the filters
# ================================================================================================
def filter_counts(frame: dict, keep: np.ndarray, out: dict, raw_kept: set, forged: np.ndarray,
                  owner_caused: np.ndarray) -> dict:
    """The four counts of defence_baselines.py for one arm. Pure."""
    n = np.int64(frame["n_nodes"])
    pid = frame["o_ids"].astype(np.int64) * n + frame["s_ids"]
    ks = set((out["ko"].astype(np.int64) * n + out["ks"]).tolist())
    oc_in_raw = raw_kept & set(pid[owner_caused].tolist())
    return {"forged_pairs_kept": int((keep & forged).sum()),
            "forged_pairs_in_its_output": len(ks & set(pid[forged].tolist())),
            "owner_caused_pairs_removed": int((~keep & owner_caused).sum()),
            "owner_caused_pairs_of_the_raw_output_missing_from_its_output": len(oc_in_raw - ks)}


def rows_part(frame: dict, baselines: dict) -> dict:
    """Design section 4. The four filters are recomputed from the frame and must equal the filter
    artefact before the restricted arms are counted. Pure."""
    import pair_frame as pf
    import reference_checks as rc
    import review_checks as rv
    import self_authorization as sa
    masks = rc.arm_masks(frame)
    masks["V_sent_registry"] = rv.record_evidence(frame, sent_registry_only=True)
    cls = pf.column(frame, "class")
    forged, oc = cls == rc.FORGED, cls == rc.OC
    if int(oc.sum()) != baselines["filters"]["strict"]["candidate_pairs_kept_by_class"][
            "owner_caused"] + baselines["filters"]["strict"]["owner_caused_pairs_removed"]:
        raise E16Error("owner-caused count of the frame differs from the filter artefact")
    names = ("raw", "owner_caused") + FILTERS + ("E_minus", "E", "V_sent_registry")
    h = rc.outputs(frame, {k: masks[k] for k in names})
    n = np.int64(frame["n_nodes"])
    raw_kept = set((h["raw"]["ko"].astype(np.int64) * n + h["raw"]["ks"]).tolist())
    if h["raw"]["summary"]["pairs_kept"] != baselines["arms"]["raw"]["pairs_kept"]:
        raise E16Error("raw output differs from the filter artefact")
    out = {}
    for name in FILTERS + ("E_minus", "E", "V_sent_registry"):
        c = filter_counts(frame, masks[name], h[name], raw_kept, forged, oc)
        if name in FILTERS:
            want = {k: baselines["filters"][name][k] for k in ROW_KEYS}
            if c != want:
                raise E16Error(f"filter {name} not reproduced: {c} against {want}")
        c["against_owner_caused"] = sa.compare(h[name], h["owner_caused"], frame["n_nodes"])
        out[name] = c
    return {"arms": out, "filters_reproduced": list(FILTERS)}


# ================================================================================================
# Part 3: transaction types
# ================================================================================================
def type_population(frame: dict, chain: str) -> np.ndarray:
    """Indices of the population of design section 5, sorted. Pure."""
    import approval_attribution as aa
    import pair_frame as pf
    import reference_checks as rc
    need = frame["need_idx"]
    pos = pf.column(frame, "registry_positive") == "1"
    per: dict[int, set] = {}
    for r in frame["rows"]:
        d = per.setdefault(int(need[r["pair"]]), set())
        d.add(r["class"])
        if r.get("r1"):
            d.add("sig")
        if r.get("r3"):
            d.add("code")
    if chain in E8_CHAINS:
        arm = rc.arm_masks(frame)["E_minus"]
        ok = [i for i, d in per.items() if arm[i] and not pos[i] and aa.OWNER_SENT in d
              and not ({"sig", "code"} & d)]
    else:
        arm = pf.column(frame, "class") == rc.OC
        ok = [i for i, d in per.items() if arm[i] and not pos[i] and aa.OWNER_SENT in d
              and aa.ALLOWANCE_SPENT not in d]
    return np.array(sorted(ok), dtype=np.int64)


def draw_sample(population: np.ndarray, size: int = SAMPLE, seed: int = SEED) -> np.ndarray:
    """Uniform draw without replacement, sorted; the whole population if smaller. Pure."""
    if len(population) <= size:
        return population.copy()
    rng = np.random.default_rng(seed)
    return np.sort(rng.choice(population, size=size, replace=False))


def owner_sent_transactions(frame: dict, sample: np.ndarray) -> dict[int, list[dict]]:
    """{pair index: [rows of class owner sent]} for the sampled pairs. Pure."""
    import approval_attribution as aa
    need = frame["need_idx"]
    want = set(sample.tolist())
    out: dict[int, list[dict]] = {}
    for r in frame["rows"]:
        i = int(need[r["pair"]])
        if i in want and r["class"] == aa.OWNER_SENT:
            out.setdefault(i, []).append(r)
    return out


def types_part(chain: str, frame: dict, call) -> dict:
    """Design section 5."""
    import two_sided as ts
    pop = type_population(frame, chain)
    sample = draw_sample(pop)
    rows = owner_sent_transactions(frame, sample)
    hashes = sorted({ts.hexstr(r["tx"]) for rs in rows.values() for r in rs})
    calls = [{"jsonrpc": "2.0", "id": h, "method": "eth_getTransactionByHash", "params": [h]}
             for h in hashes]
    got = ask(calls, ENDPOINTS[chain], call)
    check_unanswered(len(hashes), len(got), f"{chain} types")
    types: dict[str, str] = {}
    for rs in rows.values():
        for r in rs:
            h = ts.hexstr(r["tx"])
            a = got.get(h)
            if a is None:
                continue
            if (ts.hexstr(a.get("hash")) != h or ts.hexstr(a.get("from")) != ts.hexstr(r["sender"])
                    or int(a.get("blockNumber"), 16) != int(r["block"])):
                raise E16Error(f"{chain}: the answer for {h} contradicts the cache")
            types[h] = str(a.get("type", "0x0")).lower()
    by_type: dict[str, int] = {}
    for t in types.values():
        by_type[t] = by_type.get(t, 0) + 1
    all_other = 0
    for rs in rows.values():
        ts_ = [types.get(ts.hexstr(r["tx"])) for r in rs]
        if ts_ and all(t is not None and t not in ORDINARY_TYPES for t in ts_):
            all_other += 1
    lo, hi = wilson(all_other, len(sample))
    out = {"population_pairs": int(len(pop)), "pairs_drawn": int(len(sample)),
           "pairs_with_owner_sent_rows": len(rows), "transactions": len(hashes),
           "answered": len(got), "unanswered": len(hashes) - len(got),
           "by_type": dict(sorted(by_type.items())),
           "pairs_only_on_non_ordinary_types": all_other,
           "share_wilson_95": [lo, hi], "seed": SEED, "endpoints": ENDPOINTS[chain]}
    if chain == "arbitrum-one":
        out["records_below_nitro_genesis"] = sum(1 for rs in rows.values() for r in rs
                                                 if int(r["block"]) < NITRO_GENESIS)
    return out


# ================================================================================================
# Part 4: designators at the blocks of forged records
# ================================================================================================
def forged_rows(frame: dict) -> list[dict]:
    import pair_frame as pf
    import reference_checks as rc
    cls = pf.column(frame, "class")
    need = frame["need_idx"]
    return [r for r in frame["rows"] if cls[need[r["pair"]]] == rc.FORGED]


def designator_queries(rows: list[dict]) -> list[tuple[str, int]]:
    """Sorted distinct (account, block) to ask: owner and spender at b-1 and b. Pure."""
    import two_sided as ts
    q = set()
    for r in rows:
        b = int(r["block"])
        for a in (ts.hexstr(r["owner"]), ts.hexstr(r["spender"])):
            q.add((a, b - 1))
            q.add((a, b))
    return sorted(q)


def classify_code(code: str) -> str:
    """'empty', 'designator' or 'other' for an eth_getCode answer. Pure."""
    c = (code or "0x").lower()[2:]
    if not c:
        return "empty"
    if len(c) == 2 * DESIGNATOR_BYTES and c.startswith(DESIGNATOR_PREFIX):
        return "designator"
    return "other"


def load_answers(path: Path | None, ids: set) -> dict:
    """Stored eth_getCode answers {id: code} of earlier attempts of the same run, restricted to
    `ids` (change 7). A line that is not a JSON object with an id and a 0x hex result raises."""
    if path is None or not path.exists():
        return {}
    out = {}
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        r = json.loads(line)
        res = r.get("result") if isinstance(r, dict) else None
        if (not isinstance(res, str) or not res.startswith("0x")
                or any(c not in "0123456789abcdefABCDEF" for c in res[2:])):
            raise E16Error(f"{path}: line {n} is not a stored answer")
        if r.get("id") in ids:
            out[r["id"]] = res
    return out


def storing(call, path: Path | None):
    """`call` that also appends each answer without an error to `path` (change 7)."""
    if path is None:
        return call

    def wrapped(batch, url):
        resp = call(batch, url)
        lines = [json.dumps({"id": r["id"], "result": r["result"]}) for r in resp or []
                 if isinstance(r, dict) and "error" not in r and isinstance(r.get("result"), str)]
        if lines:
            with path.open("a") as fh:
                fh.write("\n".join(lines) + "\n")
        return resp
    return wrapped


def designators_part(chain: str, frame: dict, call, cache: Path | None = None,
                     progress=None) -> dict:
    """Design section 6; answers stored in and reused from `cache` (change 7)."""
    import two_sided as ts
    rows = forged_rows(frame)
    qs = designator_queries(rows)
    calls = [{"jsonrpc": "2.0", "id": f"{a}@{b}", "method": "eth_getCode", "params": [a, hex(b)]}
             for a, b in qs]
    stored = load_answers(cache, {c["id"] for c in calls})
    if cache is not None:
        cache.parent.mkdir(parents=True, exist_ok=True)
    got = ask([c for c in calls if c["id"] not in stored], DESIGNATOR_ENDPOINTS[chain],
              storing(call, cache), progress=progress)
    got.update(stored)
    check_unanswered(len(qs), len(got), f"{chain} designators")
    kind = {k: classify_code(v) for k, v in got.items()}
    held = {k.split("@")[0] for k, v in kind.items() if v == "designator"}
    other = {k.split("@")[0] for k, v in kind.items() if v == "other"}
    recs = 0
    for r in rows:
        b = int(r["block"])
        if any(kind.get(f"{ts.hexstr(a)}@{x}") == "designator"
               for a in (r["owner"], r["spender"]) for x in (b - 1, b)):
            recs += 1
    return {"forged_records": len(rows), "queries": len(qs), "answered": len(got),
            "unanswered": len(qs) - len(got), "answers_stored_earlier": len(stored),
            "accounts": len({a for a, _ in qs}),
            "accounts_holding_designator_at_a_record_block": len(held),
            "records_with_owner_or_spender_holding_designator": recs,
            "accounts_with_other_code": len(other), "endpoints": DESIGNATOR_ENDPOINTS[chain]}


# ================================================================================================
# Part 5: registry contracts, (a) and (b)
# ================================================================================================
SLOTS = {"eip1967_implementation":
         "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
         "eip1967_beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
         "eip1967_admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"}
UPGRADE_EVENTS = {"Upgraded(address)": None, "BeaconUpgraded(address)": None,
                  "AdminChanged(address,address)": None}


def event_topics() -> dict[str, str]:
    return {name: keccak(name.encode()) for name in UPGRADE_EVENTS}


def slot_address(word: str | None) -> str | None:
    """The address in the low 20 bytes of a storage word, None if the word is zero. Pure."""
    if word is None:
        return None
    v = int(word, 16)
    return None if v == 0 else "0x" + f"{v:064x}"[24:]


def registry_slots(chain: str, contracts: list[str], block: int, call) -> dict:
    zos = keccak(b"org.zeppelinos.proxy.implementation")
    slots = {**SLOTS, "zos_implementation": zos}
    calls = [{"jsonrpc": "2.0", "id": f"{c}|{name}", "method": "eth_getStorageAt",
              "params": [c, slot, hex(block)]} for c in contracts for name, slot in slots.items()]
    calls += [{"jsonrpc": "2.0", "id": f"{c}|code", "method": "eth_getCode",
               "params": [c, hex(block)]} for c in contracts]
    got = ask(calls, ENDPOINTS[chain], call)
    if len(got) != len(calls):
        raise E16Error(f"{chain}: {len(calls) - len(got)} slot or code reads unanswered")
    out = {}
    impls = set()
    for c in contracts:
        d = {name: slot_address(got[f"{c}|{name}"]) for name in slots}
        code = got[f"{c}|code"]
        d["code_keccak"] = keccak(bytes.fromhex(code[2:]))
        d["code_bytes"] = (len(code) - 2) // 2
        out[c] = d
        for name in ("eip1967_implementation", "zos_implementation"):
            if d[name]:
                impls.add(d[name])
    if impls:
        ic = [{"jsonrpc": "2.0", "id": f"{a}|code", "method": "eth_getCode", "params": [a, hex(block)]}
              for a in sorted(impls)]
        gi = ask(ic, ENDPOINTS[chain], call)
        if len(gi) != len(ic):
            raise E16Error(f"{chain}: implementation code unanswered")
        impl = {a: {"code_keccak": keccak(bytes.fromhex(gi[f"{a}|code"][2:])),
                    "code_bytes": (len(gi[f"{a}|code"]) - 2) // 2} for a in sorted(impls)}
    else:
        impl = {}
    return {"block": block, "contracts": out, "implementations": impl}


def upgrade_logs(chain: str, contracts: list[str], last: int, client=None, log=print) -> dict:
    from hypersync import FieldSelection, LogField, LogSelection, Query, StreamConfig
    if client is None:
        from src.fetch_hypersync_tx import make_client
        client = make_client(chain)
    topics = event_topics()
    sel = [LogSelection(address=contracts, topics=[list(topics.values())])]
    fs = FieldSelection(log=[LogField.BLOCK_NUMBER, LogField.ADDRESS, LogField.TOPIC0,
                             LogField.TOPIC1, LogField.DATA, LogField.TRANSACTION_HASH])

    async def collect():
        rows, cursor, rounds = [], 0, 0
        while cursor <= last:
            q = Query(from_block=cursor, to_block=last + 1, logs=sel, field_selection=fs)
            res = await client.collect_arrow(q, StreamConfig())
            rounds += 1
            g = getattr(res.data, "logs", None)
            if g is not None and g.num_rows:
                rows.extend(g.to_pylist())
            nxt = res.next_block
            if nxt is None or nxt <= cursor:
                raise RuntimeError(f"no forward progress at block {cursor} (next {nxt})")
            cursor = nxt
        return rows, rounds
    rows, rounds = asyncio.run(collect())
    return summarise_upgrades(rows, contracts, topics) | {"rounds": rounds}


def summarise_upgrades(rows: list[dict], contracts: list[str], topics: dict[str, str]) -> dict:
    """Per contract and event: count and blocks. Pure."""
    import two_sided as ts
    by_topic = {v: k for k, v in topics.items()}
    out = {c: {name: {"count": 0, "blocks": []} for name in topics} for c in contracts}
    for r in rows:
        c, t = ts.hexstr(r["address"]), ts.hexstr(r["topic0"])
        if c not in out or t not in by_topic:
            raise E16Error(f"log of {c} with topic {t} was not selected")
        e = out[c][by_topic[t]]
        e["count"] += 1
        e["blocks"].append(int(r["block_number"]))
    for c in out.values():
        for e in c.values():
            e["blocks"].sort()
    return {"by_contract": out}


# ================================================================================================
def window_of(frame: dict) -> tuple[int, int]:
    w = frame["window"]
    return int(w[0]), int(w[1])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("part", choices=PARTS)
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    ap.add_argument("--of-record", action="store_true")
    a = ap.parse_args(argv)
    if a.part == "rows" and a.chain not in E8_CHAINS:
        raise SystemExit("rows runs on Arbitrum One and Optimism only")
    import account_status as acct
    import pair_frame as pf
    import two_sided as ts
    results_dir = Path(a.results_dir)
    t0 = time.time()
    frame, frame_sha = pf.load(a.chain, with_e11=a.chain in E8_CHAINS, artefacts_dir=results_dir)
    w0, w1 = window_of(frame)
    inputs: dict = {"frame_sha256": frame_sha, "frame_artefacts": frame["artefacts"]}
    if a.part == "prefix":
        import deposit_reuse as dr
        tx, lg, manifest = ts.load_pull(a.chain)
        registry = set(ts.registry_of(a.chain, results_dir))
        rec_path = results_dir / f"two_sided_{a.chain}_w{w0}-{w1}.json"
        record = json.loads(rec_path.read_text())
        if record.get("run_status") != "of record":
            raise E16Error("the E15 result is not of record")
        kinds, _ = acct.load_cache(acct.CACHE_DIR / f"{a.chain}.json")
        exch_m, _ = dr.load_exchange_addresses(a.chain, "dune")
        exchanges = {"0x" + bytes(r).hex() for r in np.asarray(exch_m, np.uint8)}
        body = prefix_part(a.chain, frame, tx, lg, registry, kinds, exchanges, acct.EOA_ACTIVE,
                           record)
        inputs |= {"pull_manifest": manifest, "e15_result_sha256": sha256_file(rec_path),
                   "account_kinds_sha256": sha256_file(acct.CACHE_DIR / f"{a.chain}.json")}
    elif a.part == "rows":
        bpath = results_dir / f"defence_baselines_{a.chain}_w{w0}-{w1}.json"
        body = rows_part(frame, json.loads(bpath.read_text()))
        inputs["defence_baselines_sha256"] = sha256_file(bpath)
    elif a.part == "types":
        body = types_part(a.chain, frame, acct._default_call)
    elif a.part == "designators":
        body = designators_part(
            a.chain, frame, acct._default_call,
            cache=DESIGNATOR_CACHE / f"designators_{a.chain}.jsonl" if a.of_record else None,
            progress=lambda t: print(t, file=sys.stderr, flush=True))
    else:
        contracts = ts.registry_of(a.chain, results_dir)
        body = {"slots": registry_slots(a.chain, contracts, w1, acct._default_call),
                "upgrades": upgrade_logs(a.chain, contracts, w1)}
    result = {"chain": a.chain, "part": a.part, "window": [w0, w1],
              "design": "docs/EXPERIMENT_ROUND5_CHECKS.md", **body,
              "run_status": "of record" if a.of_record else "development",
              "manifest": {"design_sha256": sha256_file(DESIGN),
                           "code_sha256": {p: sha256_file(HERE / p) for p in
                                           ("round5_checks.py", "two_sided.py", "reference_checks.py",
                                            "review_checks.py", "pair_frame.py",
                                            "self_authorization.py")},
                           **inputs,
                           "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
              "seconds": round(time.time() - t0, 1)}
    name = f"e16_{a.part}_{a.chain}_w{w0}-{w1}" + ("" if a.of_record else "_DEV") + ".json"
    (results_dir / name).write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: written {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
