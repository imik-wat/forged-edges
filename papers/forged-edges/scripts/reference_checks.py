#!/usr/bin/env python3
"""Reference comparisons for the forged pairs and the restricted heuristic (E13).

Design: `docs/EXPERIMENT_REFERENCE.md`, fixed and timestamped on 2026-12-04 before this script was
run. Offline except the description of Base (section 8), which fetches transaction bodies and
explorer names from public endpoints.

Parts (design sections)
-----------------------
4 null       R draws that remove from the raw arm as many non-forged candidate pairs as there are
             forged ones, matched on owner out-degree and spender in-degree ({1, 2-10, >10}; coarsened
             to {<=10, >10}, then unstratified, if a stratum cannot be filled). Each draw is compared
             with the raw output; p = (1 + #{draws with share >= observed}) / (R + 1) per share.
             Reading per share: "exceeds matched removal" if p <= 0.05.
5 concentration  leaving out a sending account (a token) treats its forged records as not forged:
             a forged pair with such a record goes back into the no-forged arm. Reading: "carried by
             one account" ("token") if some leave-out makes the no-forged comparison read other than
             moves; run only where it reads moves.
6.1 Hop      kept pairs with both ends in a Hop cluster (`hop_clusters.py`), same or different
             cluster, per arm; entities holding addresses of two or more clusters. Reading
             "uninformative" if the raw output has fewer than 30 such pairs.
6.2 poisoning  forged pairs whose `fs_class` is poisoning (released pair lists, joined by
             pseudonym with the release key), kept per arm. No reading.
7 evidence   B0 = E_pos or E_sent; B1 = B0 with E_spent (must equal the owner-caused arm of record);
             E_minus = B0 with E_sig and E_code (must equal E without the spent-only pairs); E (must
             reproduce E8). Each compared with the no-forged arm. Words of the comparison rule.
8 Base       tokens of the forged records; the `to` and the selector of their transactions; the
             explorer name of the contracts that carry most records. No reading.
Also described (no reading): the registry of the chain and the period of the account-kind lookups.
Change of 2026-12-04, operational (design section 9): the first run of record on Base ended with
HTTP 403 from the block explorer before writing its result. An explorer refusal is now recorded per
address ("refused") and the description goes on without that name; nothing else changed.

Arms (all over the frame's node ids, limit of ten): raw; no_forged (attribution classes);
owner_caused (attribution classes, = B1); B0; and on chains with E8: no_forged_primary, E_minus, E;
on chains with E11: strict (= registry_positive) and the three filters of defence_baselines.py.

Inputs: the frame of `pair_frame.py`; the artefacts of record of the attribution, E8 and
evidence_kinds; the Hop snapshot; the released pair lists and the release key (poisoning, Arbitrum
One and Optimism); `analysis/config/tokens.json`; the account-kind cache (lookup times).
Output: `results/reference_<chain>_w<from>-<to>.json`.
Failure modes (loud): any comparison that should reproduce an artefact and does not
(ReferenceCheckError); a released pair that the frame lacks; a Hop snapshot that differs from its
record; a transaction body whose sender differs from its receipt.
Complexity: one heuristic run per null draw and per left-out account or token.
Dependencies: numpy, scipy, pyarrow; the scripts named above.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import approval_attribution as aa  # noqa: E402
import defence_baselines as db  # noqa: E402
import evidence_kinds as ek  # noqa: E402
import hop_clusters as hc  # noqa: E402
import pair_frame as pf  # noqa: E402
import undecided_pairs as up  # noqa: E402

sa, xp = aa.sa, pf.xp
SEED, DRAWS, P_LEVEL, MIN_REFERENCE_PAIRS = 20261204, 1000, 0.05, 30
SHARES = ("pairs_differing_share", "addresses_differing_share", "entities_differing_share")
SHARE_NAMES = ("pairs", "addresses", "entities")
DESIGN = HERE.parent / "docs" / "EXPERIMENT_REFERENCE.md"
DESIGN_E18 = HERE.parent / "docs" / "EXPERIMENT_ETHEREUM.md"   # runs E13 on eth, unchanged
CHAINS = ("arbitrum-one", "optimism", "base", "eth")     # eth: E18 (docs/EXPERIMENT_ETHEREUM.md)
E11_CHAINS = E8_CHAINS = ("arbitrum-one", "optimism")
REGISTRY_FILE = xp.REPO / "analysis" / "config" / "tokens.json"
PAIRS_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/release/pairs")
EXPLORER = {"base": "https://base.blockscout.com/api/v2/addresses/"}
TOP_CONTRACTS = 3
# Operational (design section 8): public Base endpoints for transaction bodies, measured on
# 2026-12-01 for `account_status.py`; batch sizes as there.
BASE_TX_ENDPOINTS = (up.Endpoint("https://base-mainnet.public.blastapi.io", 10, 0.25),
                     up.Endpoint("https://base-rpc.publicnode.com", 10, 1.0),
                     up.Endpoint("https://base.drpc.org", 3, 1.5))
FORGED, OC = aa.FORGED, aa.OWNER_CAUSED


class ReferenceCheckError(RuntimeError):
    """A comparison that should reproduce an artefact of record does not."""


def shares_of(c: dict) -> list:
    return [c[k] for k in SHARES]


# ================================================================================================
# Arms
# ================================================================================================
def evidence_masks(frame: dict) -> dict[str, np.ndarray]:
    """Per candidate pair: E_pos (class bit A), and the kinds owner_sent, allowance_spent,
    owner_signed (R1), owner_code (R3) from the records."""
    m = len(frame["o_ids"])
    out = {"pos": pf.column(frame, "registry_positive") == "1"}
    for k in ("sent", "spent", "sig", "code"):
        out[k] = np.zeros(m, bool)
    names = {aa.OWNER_SENT: "sent", aa.ALLOWANCE_SPENT: "spent", ek.OWNER_SIGNED: "sig",
             ek.OWNER_CODE: "code"}
    need = frame["need_idx"]
    for j, kinds in ek.pair_evidence(frame["rows"]).items():
        for kind in kinds:
            out[names[kind]][need[j]] = True
    return out


def arm_masks(frame: dict) -> dict[str, np.ndarray]:
    m = len(frame["o_ids"])
    cls = pf.column(frame, "class")
    ev = evidence_masks(frame)
    arms = {"raw": np.ones(m, bool), "no_forged": cls != FORGED, "owner_caused": cls == OC,
            "B0": ev["pos"] | ev["sent"]}
    b1 = arms["B0"] | ev["spent"]
    if not np.array_equal(b1, arms["owner_caused"]):
        raise ReferenceCheckError(f"B0 with E_spent differs from the owner-caused arm in "
                                  f"{int((b1 != arms['owner_caused']).sum())} pairs")
    if "e8_primary" in frame["columns"]:
        primary = pf.column(frame, "e8_primary")
        spent_only = pf.column(frame, "w1_allowance_spent_only") == "1"
        arms["no_forged_primary"] = primary != FORGED
        arms["E"] = primary == OC
        arms["E_minus"] = arms["E"] & ~spent_only
        alt = arms["B0"] | ev["sig"] | ev["code"]
        if not np.array_equal(alt, arms["E_minus"]):
            raise ReferenceCheckError(f"B0 with E_sig and E_code differs from E without the "
                                      f"spent-only pairs in {int((alt != arms['E_minus']).sum())} "
                                      f"pairs")
    if "e11_state_consistent" in frame["columns"]:
        arms["strict"] = ev["pos"]
        for f in ("no_zero_records", "state_change", "state_consistent"):
            arms[f] = pf.column(frame, f"e11_{f}") == "1"
    return arms


def outputs(frame: dict, masks: dict) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    return {k: sa.heuristic(o[v], s[v], n) for k, v in masks.items()}


def check_record(frame: dict, h: dict, attribution: dict, e8: dict | None) -> dict:
    n = frame["n_nodes"]
    got = {"raw_vs_no_forged": sa.compare(h["raw"], h["no_forged"], n),
           "raw_vs_owner_caused": sa.compare(h["raw"], h["owner_caused"], n)}
    for k, v in got.items():
        if v != attribution["comparisons"][k]:
            raise ReferenceCheckError(f"{k} does not reproduce the attribution artefact")
    if e8 is not None:
        ten = e8["loss_at_the_limit_of_ten"]
        if sa.compare(h["no_forged"], h["owner_caused"], n) != ten["old"]["comparison"]:
            raise ReferenceCheckError("B1 does not reproduce E8 loss_at_the_limit_of_ten.old")
        if sa.compare(h["no_forged_primary"], h["E"], n) != ten["primary"]["comparison"]:
            raise ReferenceCheckError("E does not reproduce E8 loss_at_the_limit_of_ten.primary")
    return {"attribution_comparisons": "reproduced",
            "e8_loss": "reproduced" if e8 is not None else "no E8 artefact for this chain"}


# ================================================================================================
# 4. Null comparison
# ================================================================================================
def bucket_fine(d: np.ndarray) -> np.ndarray:
    return np.where(d <= 1, 0, np.where(d <= sa.DEGREE_CAP, 1, 2))


def bucket_coarse(d: np.ndarray) -> np.ndarray:
    return np.where(d <= sa.DEGREE_CAP, 0, 1)


def strata(o: np.ndarray, s: np.ndarray, n: int, forged: np.ndarray) -> tuple[str, np.ndarray]:
    """(level, stratum of every candidate pair): the finest level at which every stratum holds
    at least as many non-forged pairs as forged ones."""
    outd, ind = np.bincount(o, minlength=n), np.bincount(s, minlength=n)
    levels = (("fine", bucket_fine(outd[o]) * 3 + bucket_fine(ind[s])),
              ("coarse", bucket_coarse(outd[o]) * 2 + bucket_coarse(ind[s])),
              ("none", np.zeros(len(o), np.int64)))
    for name, st in levels:
        need = Counter(st[forged].tolist())
        if all(int((~forged & (st == k)).sum()) >= c for k, c in need.items()):
            return name, st
    raise ReferenceCheckError("fewer non-forged than forged candidate pairs")


def null_comparison(o, s, n, forged, raw_h, observed: dict, draws: int = DRAWS, seed: int = SEED,
                    log=print) -> dict:
    t0 = time.time()
    level, st = strata(o, s, n, forged)
    need = dict(sorted(Counter(st[forged].tolist()).items()))
    pools = {k: np.flatnonzero(~forged & (st == k)) for k in need}
    rng = np.random.default_rng(seed)
    obs = shares_of(observed)
    vals, readings = [], Counter()
    for r in range(draws):
        drop = np.concatenate([rng.choice(pools[k], size=c, replace=False) for k, c in need.items()])
        keep = np.ones(len(o), bool)
        keep[drop] = False
        c = sa.compare(raw_h, sa.heuristic(o[keep], s[keep], n), n)
        vals.append(shares_of(c))
        readings[c["reading"]] += 1
        if r % 200 == 0:
            log(f"null draw {r:,} of {draws:,}, {time.time() - t0:.0f}s")
    v = np.asarray(vals, float)
    per = {}
    for i, name in enumerate(SHARE_NAMES):
        p = (1 + int((v[:, i] >= obs[i]).sum())) / (draws + 1)
        per[name] = {"observed": obs[i], "p": p,
                     "null_median": float(np.median(v[:, i])),
                     "null_q95": float(np.quantile(v[:, i], 0.95)),
                     "null_max": float(v[:, i].max()),
                     "reading": "exceeds matched removal" if p <= P_LEVEL else "does not exceed"}
    return {"draws": draws, "seed": seed, "stratification": level,
            "forged_pairs_by_stratum": {str(k): c for k, c in need.items()},
            "null_readings": dict(readings),
            "share_of_draws_reading_moves": readings["moves"] / draws,
            "by_share": per, "seconds": round(time.time() - t0, 1)}


# ================================================================================================
# 5. Concentration
# ================================================================================================
def forged_records(frame: dict) -> list[dict]:
    cls = pf.column(frame, "class")
    need = frame["need_idx"]
    return [{"i": int(need[r["pair"]]), "sender": r["sender"], "token": r["token"], "tx": r["tx"],
             "owner": r["owner"], "spender": r["spender"]}
            for r in frame["rows"] if cls[need[r["pair"]]] == FORGED]


def leave_one_out(o, s, n, forged, raw_h, groups: dict, log=print) -> dict:
    t0 = time.time()
    per = {}
    for g, (key, idx) in enumerate(sorted(groups.items())):
        keep = ~forged
        keep = keep.copy()
        keep[np.fromiter(idx, np.int64)] = True
        c = sa.compare(raw_h, sa.heuristic(o[keep], s[keep], n), n)
        per[key] = {"pairs_returned": len(idx), "shares": shares_of(c), "reading": c["reading"]}
        if g % 200 == 0:
            log(f"leave-one-out {g:,} of {len(groups):,}, {time.time() - t0:.0f}s")
    changing = sorted(k for k, v in per.items() if v["reading"] != "moves")
    mins = {name: min(v["shares"][i] for v in per.values()) for i, name in enumerate(SHARE_NAMES)}
    worst = max(per, key=lambda k: per[k]["pairs_returned"]) if per else None
    return {"groups": len(per), "groups_changing_the_reading": len(changing),
            "smallest_share": mins, "largest_group_pairs": per[worst]["pairs_returned"] if worst else 0,
            "largest_group_reading": per[worst]["reading"] if worst else None,
            "largest_group_shares": dict(zip(SHARE_NAMES, per[worst]["shares"])) if worst else None,
            "per_group_readings": dict(Counter(v["reading"] for v in per.values())),
            "seconds": round(time.time() - t0, 1)}


def concentration(o, s, n, forged, raw_h, observed: dict, recs: list[dict], attribution: dict,
                  log=print) -> dict:
    by_sender: dict = {}
    by_token: dict = {}
    for r in recs:
        by_sender.setdefault(r["sender"], set()).add(r["i"])
        by_token.setdefault(r["token"], set()).add(r["i"])
    fp = attribution["forged_pairs"]
    if len(by_sender) != fp["distinct_transaction_senders"] or len(recs) != fp["records"]:
        raise ReferenceCheckError("forged records or their senders differ from the attribution")
    if observed["reading"] != "moves":
        return {"run": False, "reason": "the no-forged comparison does not read moves"}
    out = {"run": True}
    for name, groups, word in (("accounts", by_sender, "account"), ("tokens", by_token, "token")):
        res = leave_one_out(o, s, n, forged, raw_h, groups, log)
        res["reading"] = (f"carried by one {word}" if res["groups_changing_the_reading"]
                          else f"not carried by one {word}")
        out[name] = res
    return out


# ================================================================================================
# 6. Reference sets
# ================================================================================================
def cluster_ids(nodes: list[str], cid: dict[str, int]) -> np.ndarray:
    return np.asarray([cid.get(a.lower(), -1) for a in nodes], np.int64)


def reference_counts(h: dict, cl: np.ndarray) -> dict:
    a, b = cl[h["ko"]], cl[h["ks"]]
    both = (a >= 0) & (b >= 0)
    same = both & (a == b)
    lab = h["labels"]
    m = (lab >= 0) & (cl >= 0)
    multi = 0
    if m.any():
        pairs = np.unique(np.stack([lab[m], cl[m]], axis=1), axis=0)
        _, cnt = np.unique(pairs[:, 0], return_counts=True)
        multi = int((cnt >= 2).sum())
    k, nb = int(same.sum()), int(both.sum())
    return {"pairs_with_both_ends_in_clusters": nb, "same_cluster": k, "different_clusters": nb - k,
            "share_same_cluster": (k / nb) if nb else None,
            "share_same_cluster_wilson95": db.wilson(k, nb) if nb else None,
            "output_addresses_in_clusters": int(m.sum()),
            "entities_with_addresses_of_two_or_more_clusters": multi}


def hop_reference(frame: dict, h: dict, hop_dir: Path) -> dict:
    issues, src = hc.load(hop_dir)
    cid, counts = hc.clusters(issues)
    cl = cluster_ids(frame["nodes"], cid)
    per = {k: reference_counts(v, cl) for k, v in h.items()}
    raw_n = per["raw"]["pairs_with_both_ends_in_clusters"]
    return {"source": {k: src[k] for k in ("source", "fetched_utc", "issues", "snapshot_sha256")},
            "clusters": counts, "candidate_addresses_in_clusters": int((cl >= 0).sum()),
            "by_arm": per,
            "reading": ("uninformative" if raw_n < MIN_REFERENCE_PAIRS else "reported"),
            "threshold_pairs": MIN_REFERENCE_PAIRS}


def released_poisoning(frame: dict, key: bytes, pairs_dir: Path) -> tuple[np.ndarray, dict]:
    """Mask of the candidate pairs whose released `fs_class` is poisoning."""
    chain = frame["chain"]
    meta = json.loads((Path(pairs_dir) / f"pairs_{chain}.json").read_text())
    data = (Path(pairs_dir) / meta["file"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise ReferenceCheckError("the released pair list differs from its record")
    pseudo = xp.pseudonymise(key, chain, frame["nodes"])
    index = {(pseudo[o], pseudo[s]): i for i, (o, s) in
             enumerate(zip(frame["o_ids"].tolist(), frame["s_ids"].tolist()))}
    cls = pf.column(frame, "class")
    mask = np.zeros(len(frame["o_ids"]), bool)
    rows = 0
    for row in csv.DictReader(io.StringIO(gzip.decompress(data).decode("ascii"))):
        rows += 1
        i = index.get((row["owner"], row["spender"]))
        if i is None:
            raise ReferenceCheckError("a released pair is not in the frame")
        if row["class"] != cls[i]:
            raise ReferenceCheckError("a released class differs from the frame's")
        if row.get("fs_class") == "poisoning":
            mask[i] = True
    if rows != len(frame["o_ids"]):
        raise ReferenceCheckError("the released list and the frame differ in size")
    want = meta["counts"]["by_column"].get("fs_class", {}).get("poisoning")
    if want is None or int(mask.sum()) != want:
        raise ReferenceCheckError("poisoning pairs differ from the released counts")
    return mask, {"file": meta["file"], "sha256": meta["sha256"]}


def poisoning_kept(frame: dict, h: dict, mask: np.ndarray) -> dict:
    n = frame["n_nodes"]
    ids = frame["o_ids"][mask] * np.int64(n) + frame["s_ids"][mask]
    out = {}
    for k, v in h.items():
        kept = v["ko"] * np.int64(n) + v["ks"]
        out[k] = int(np.isin(ids, kept).sum())
    return {"poisoning_pairs": int(mask.sum()), "kept_by_arm": out}


# ================================================================================================
# 7. Evidence
# ================================================================================================
def evidence_block(frame: dict, h: dict) -> dict:
    n = frame["n_nodes"]
    ref = "no_forged_primary" if "no_forged_primary" in h else "no_forged"
    arms = [a for a in ("B0", "owner_caused", "E_minus", "E") if a in h]
    return {"reference_arm": ref, "outputs": {a: h[a]["summary"] for a in arms},
            "against_the_reference": {a: sa.compare(h[ref], h[a], n) for a in arms},
            "E_minus_against_E": sa.compare(h["E"], h["E_minus"], n) if "E" in h else None,
            "note": "B1 is the owner-caused arm of record; readings computed after E8"}


# ================================================================================================
# 8. Description of Base, and of the inputs
# ================================================================================================
def explorer_get(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": hc.USER_AGENT,
                                               "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def explorer_names(chain: str, addresses: list[str], get=explorer_get,
                   cache_dir: Path = HERE.parent / "data" / "explorer") -> dict:
    """Names of contracts at the public block explorer. A refusal (an HTTP error) is recorded as
    such for that address and is not cached, so that no name is ever invented and the run of
    record still ends; see the change of 2026-12-04 in the header."""
    cache_path = Path(cache_dir) / f"{chain}.json"
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    refused = {}
    for a in addresses:
        if a not in cache:
            try:
                d = get(EXPLORER[chain] + a)
            except urllib.error.HTTPError as exc:
                refused[a] = {"name": None, "refused": f"HTTP {exc.code}",
                              "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                continue
            cache[a] = {"name": d.get("name"), "is_contract": d.get("is_contract"),
                        "is_verified": d.get("is_verified"),
                        "implementations": [x.get("name") for x in d.get("implementations") or []],
                        "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            time.sleep(1.0)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, indent=1, sort_keys=True) + "\n")
    return {a: refused.get(a) or cache[a] for a in addresses}


def registry_file(chain: str) -> Path:
    """The registry of `chain`: a file of this tree for the chains of
    `edge_provenance.REGISTRY_CONFIG`, else the shared `analysis/config/tokens.json`."""
    return aa.ep.registry_config(chain) or REGISTRY_FILE


def registry_symbols(chain: str, path: Path | None = None) -> dict:
    d = json.loads(Path(path or registry_file(chain)).read_text())
    return {a.lower(): v.get("symbol") for a, v in d["chains"][chain].items()}


def describe_base(frame: dict, recs: list[dict], endpoints=BASE_TX_ENDPOINTS, call=up.rpc_call,
                  cache_dir: Path = HERE.parent / "data", get=explorer_get, log=print) -> dict:
    sym = registry_symbols(frame["chain"])
    tokens = Counter(r["token"] for r in recs)
    hashes = sorted({r["tx"] for r in recs})
    expected = {r["tx"]: r["sender"] for r in recs}
    pf.allow_network()
    bodies, stats = up.fetch_transactions(hashes, list(endpoints), call, expected,
                                          Path(cache_dir) / "transactions" / f"{frame['chain']}.jsonl",
                                          log=log)
    if stats["missing"]:
        raise ReferenceCheckError(f"{stats['missing']} transaction bodies could not be fetched")
    audit = up.audit_transactions(bodies, list(endpoints), call)
    to_by_record = Counter(bodies[r["tx"]]["to"] for r in recs)
    selector = Counter((bodies[r["tx"]]["input"] or "0x")[:10] for r in recs)
    top = [a for a, _ in to_by_record.most_common(TOP_CONTRACTS) if a]
    names = explorer_names(frame["chain"], top, get, Path(cache_dir) / "explorer")
    by_spender = sum(1 for r in recs if r["sender"] == r["spender"])
    return {"records": len(recs), "transactions": len(hashes),
            "tokens": [{"token": t, "symbol": sym.get(t), "records": c}
                       for t, c in tokens.most_common()],
            "called_contracts": [{"to": a, "records": c} for a, c in to_by_record.most_common(10)],
            "selectors": [{"selector": k, "records": c} for k, c in selector.most_common(5)],
            "explorer": names, "records_sent_by_their_named_spender": by_spender,
            "fetch": {k: stats[k] for k in ("transactions", "from_cache", "fetched", "missing")},
            "audit": audit}


def describe_inputs(chain: str, cache_dir: Path = HERE.parent / "data",
                    registry: Path | None = None) -> dict:
    d = json.loads(Path(registry or registry_file(chain)).read_text())
    reg = d["chains"][chain]
    doc = json.loads((Path(cache_dir) / "account_status" / f"{chain}.json").read_text())
    lk = doc.get("lookups", [])
    return {"registry": {"tokens": len(reg), "symbols": sorted(v.get("symbol") for v in reg.values()),
                         "contracts": sorted(({"symbol": v.get("symbol"), "address": a.lower()}
                                              for a, v in reg.items()),
                                             key=lambda x: (str(x["symbol"]), x["address"])),
                         "source": d["_meta"].get("source"),
                         "verified_date": d["_meta"].get("verified_date")},
            "account_kind_lookups": {"sessions": len(lk),
                                     "first_start_utc": min(x["utc_start"] for x in lk) if lk else None,
                                     "last_end_utc": max(x["utc_end"] for x in lk) if lk else None}}


# ================================================================================================
# Run
# ================================================================================================
def find_artefact(results_dir: Path, stem: str, chain: str) -> Path | None:
    hits = sorted(p for p in Path(results_dir).glob(f"{stem}_{chain}_w0-*.json")
                  if "PILOT" not in p.name and "FAILED" not in p.name)
    if len(hits) > 1:
        raise FileNotFoundError(f"several {stem} artefacts of record for {chain}: {hits}")
    return hits[0] if hits else None


def run(frame: dict, attribution: dict, e8: dict | None, hop_dir: Path, key: bytes | None,
        pairs_dir: Path | None, draws: int = DRAWS, seed: int = SEED, describe=None,
        log=print) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    masks = arm_masks(frame)
    h = outputs(frame, masks)
    record = check_record(frame, h, attribution, e8)
    forged = ~masks["no_forged"]
    observed = sa.compare(h["raw"], h["no_forged"], n)
    recs = forged_records(frame)
    out = {"design": "docs/EXPERIMENT_REFERENCE.md", "window": {"blocks": frame["window"]},
           "degree_limit": sa.DEGREE_CAP, "seed": seed,
           "arm_pairs": {k: int(v.sum()) for k, v in masks.items()},
           "arm_outputs": {k: v["summary"] for k, v in h.items()},
           "checks_against_the_record": record, "no_forged_comparison": observed}
    out["null"] = null_comparison(o, s, n, forged, h["raw"], observed, draws, seed, log)
    out["concentration"] = concentration(o, s, n, forged, h["raw"], observed, recs, attribution, log)
    out["hop"] = hop_reference(frame, h, hop_dir)
    if key is not None and pairs_dir is not None and "e11_state_consistent" in frame["columns"]:
        mask, src = released_poisoning(frame, key, pairs_dir)
        out["poisoning"] = poisoning_kept(frame, h, mask) | {"source": src}
    out["evidence"] = evidence_block(frame, h)
    if describe is not None:
        out["description"] = describe(frame, recs)
    out["readings"] = {
        "null": {k: v["reading"] for k, v in out["null"]["by_share"].items()},
        "concentration": ({k: out["concentration"][k]["reading"] for k in ("accounts", "tokens")}
                          if out["concentration"]["run"] else "not run"),
        "hop": out["hop"]["reading"]}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--draws", type=int, default=DRAWS)
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--results-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--frame-dir", default=str(pf.FRAME_DIR))
    ap.add_argument("--hop-dir", default=str(hc.DIR))
    ap.add_argument("--pairs-dir", default=str(PAIRS_DIR))
    ap.add_argument("--key", default=str(xp.DEFAULT_KEY))
    ap.add_argument("--of-record", action="store_true")
    a = ap.parse_args(argv)
    if a.of_record and (a.draws != DRAWS or a.seed != SEED):
        ap.error("--of-record needs the default draws and seed")
    results_dir = Path(a.results_dir)
    t0 = time.time()
    frame, frame_sha = pf.load(a.chain, with_e11=a.chain in E11_CHAINS,
                               frame_dir=Path(a.frame_dir), artefacts_dir=results_dir)
    ap_path = find_artefact(results_dir, "approval_attribution", a.chain)
    e8_path = find_artefact(results_dir, "undecided_pairs", a.chain)
    attribution = json.loads(ap_path.read_text())
    e8 = json.loads(e8_path.read_text()) if e8_path else None
    key = xp.load_or_create_key(Path(a.key), create=False) if a.chain in E11_CHAINS else None
    describe = describe_base if a.chain == "base" else None
    result = run(frame, attribution, e8, Path(a.hop_dir), key, Path(a.pairs_dir), a.draws, a.seed,
                 describe)
    result["inputs_described"] = describe_inputs(a.chain)
    result["chain"] = a.chain
    result["run_status"] = "of record" if a.of_record else "development"
    result["validation"] = {"ok": True, "checks_against_the_record": "passed"}
    src = json.loads((Path(a.hop_dir) / hc.SOURCE.name).read_text())
    result["manifest"] = {
        "design_sha256": pf.sha256_file(DESIGN),
        "code_sha256": {p: pf.sha256_file(HERE / p) for p in
                        ("reference_checks.py", "hop_clusters.py", "pair_frame.py",
                         "export_pairs.py", "self_authorization.py", "evidence_kinds.py")},
        "frame_sha256": frame_sha, "frame_artefacts": frame["artefacts"],
        "inputs": {p.name: pf.sha256_file(p) for p in (ap_path, e8_path) if p},
        "hop_snapshot_sha256": src["snapshot_sha256"],
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if a.chain == "eth":
        result["manifest"]["design_e18_sha256"] = pf.sha256_file(DESIGN_E18)
    result["seconds"] = round(time.time() - t0, 1)
    w = frame["window"]
    name = f"reference_{a.chain}_w{w[0]}-{w[1]}" + ("" if a.of_record else "_DEV") + ".json"
    (results_dir / name).write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: {result['readings']} -> {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
