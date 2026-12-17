#!/usr/bin/env python3
"""Further checks (E14).

Design: `docs/EXPERIMENT_REVIEW_CHECKS.md`, fixed and timestamped on 2026-12-05 before this script
was run. Offline except part 6 (designators), which asks public endpoints for code.

Parts (design sections)
-----------------------
4 agreement  adjusted Rand index and pairwise precision and recall over the addresses of the union
             of two outputs (an address outside one output is a singleton there), for (raw,
             no_forged), (raw, owner_caused) and with E8 (no_forged_primary, E_minus); the second arm
             is the reference. Holm correction of the nine p-values of the E13 null comparison;
             reading per share and chain "exceeds matched removal after correction" if the adjusted
             p is at most 0.05.
5 variants   per-record evidence from the frame rows (class owner sent = E_sent, flag R1 = E_sig,
             flag R3 = E_code); must reproduce E_minus. V_sent_registry (E_sent only on registry
             tokens), V_sig_registry (E_sig only on registry tokens with nonzero value), V_no_code.
             Each compared with E_minus and with no_forged_primary.
6 account abstraction  forged records sent in type-4 transactions or to an ERC-4337 entry point
             (transaction-body cache of record); owners and spenders of forged pairs holding an
             EIP-7702 designator at the time of the run (probe call: code size 23, prefix ef0100).
7 limit      the heuristic applied to the kept pairs of each output returns that output.
8 labels     public labels as a reference set (same counts and rule as the Hop clusters of E13).

Inputs: the frame of `pair_frame.py`; the artefacts of record of the attribution and of E13
(`reference_<chain>_*.json`, for the p-values); `data/transactions/<chain>.jsonl`; the label files
in `data/labels/` with their pinned SHA-256; `analysis/config/tokens.json` is not read (the frame's
`registry` flag per record is used).
Output: `results/review_checks_<chain>_w<from>-<to>.json`.
Failure modes (loud): per-record evidence that does not reproduce E_minus or the owner-caused arm
(ReviewCheckError); an output that changes when the limit is applied again (reported, and the
run fails validation); a label file whose digest differs from its SOURCE.json; a transaction body
whose sender differs from the record's sender.
Complexity: one heuristic run per arm and variant; O(pairs + nodes) each.
Dependencies: numpy, scipy; the scripts named above.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import approval_attribution as aa  # noqa: E402
import pair_frame as pf  # noqa: E402
import reference_checks as rc  # noqa: E402

sa = aa.sa
DESIGN = HERE.parent / "docs" / "EXPERIMENT_REVIEW_CHECKS.md"
DESIGN_E18 = HERE.parent / "docs" / "EXPERIMENT_ETHEREUM.md"
DATA = HERE.parent / "data"
LABELS = DATA / "labels"
CHAINS = ("arbitrum-one", "optimism", "base")
# E18 (docs/EXPERIMENT_ETHEREUM.md, section 3): only the pairwise measures of E14. Kept out of
# CHAINS, which also selects the inputs of the Holm correction of the three rollups.
AGREEMENT_ONLY_CHAINS = ("eth",)
E8_CHAINS = ("arbitrum-one", "optimism")
HOLM_LEVEL = 0.05
MIN_REFERENCE_PAIRS = rc.MIN_REFERENCE_PAIRS
ENTRY_POINTS = frozenset({"0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789",
                          "0x0000000071727de22e5e9d8baf0edac6f37da032",
                          "0x4337084d9e255ff0702461cf8895ce9e3b5ff108"})
TYPE_7702 = "0x4"
DESIGNATOR_SIZE, DESIGNATOR_HEAD = 23, bytes.fromhex("ef0100")
PROBE_BATCH = acct.PROBE_BATCH
FORGED, OC = aa.FORGED, aa.OWNER_CAUSED


class ReviewCheckError(RuntimeError):
    """A check that must reproduce an artefact of record does not."""


# ================================================================================================
# 4. Agreement
# ================================================================================================
def _comb2(x: np.ndarray) -> float:
    x = x.astype(np.float64)
    return float((x * (x - 1) / 2).sum())


def union_labels(a: dict, b: dict) -> tuple[np.ndarray, np.ndarray]:
    """Entity labels of the addresses in the union of two outputs; an address outside one output
    gets a fresh singleton label there."""
    union = np.flatnonzero(a["member"] | b["member"])
    la, lb = a["labels"][union].copy(), b["labels"][union].copy()
    for lab in (la, lb):
        miss = lab < 0
        base = (lab.max() + 1) if len(lab) and lab.max() >= 0 else 0
        lab[miss] = base + np.arange(int(miss.sum()))
    return la, lb


def agreement(a: dict, b: dict) -> dict:
    """Adjusted Rand index and pairwise precision/recall of output a against reference b."""
    la, lb = union_labels(a, b)
    n = len(la)
    if n < 2:
        return {"addresses": n, "adjusted_rand_index": None, "pairwise_precision": None,
                "pairwise_recall": None}
    _, ia = np.unique(la, return_inverse=True)
    _, ib = np.unique(lb, return_inverse=True)
    joint = ia.astype(np.int64) * (int(ib.max()) + 1) + ib
    _, nij = np.unique(joint, return_counts=True)
    sum_ij = _comb2(nij)
    sum_a = _comb2(np.bincount(ia))
    sum_b = _comb2(np.bincount(ib))
    total = n * (n - 1) / 2
    expected = sum_a * sum_b / total
    denom = (sum_a + sum_b) / 2 - expected
    ari = (sum_ij - expected) / denom if denom else 1.0
    return {"addresses": int(n), "address_pairs_together_first": sum_a,
            "address_pairs_together_second": sum_b, "address_pairs_together_both": sum_ij,
            "adjusted_rand_index": float(ari),
            "pairwise_precision": (sum_ij / sum_a) if sum_a else None,
            "pairwise_recall": (sum_ij / sum_b) if sum_b else None}


def holm(pvalues: dict[str, float], level: float = HOLM_LEVEL) -> dict[str, dict]:
    """Holm's step-down adjustment; adjusted p = running max of (m - rank) * p, capped at 1."""
    items = sorted(pvalues.items(), key=lambda kv: (kv[1], kv[0]))
    m, running, out = len(items), 0.0, {}
    for rank, (k, p) in enumerate(items):
        running = max(running, min(1.0, (m - rank) * p))
        out[k] = {"p": p, "adjusted_p": running,
                  "reading": ("exceeds matched removal after correction" if running <= level
                              else "does not exceed")}
    return out


def e13_pvalues(results_dir: Path) -> tuple[dict[str, float], dict[str, str]]:
    ps, files = {}, {}
    for chain in CHAINS:
        path = rc.find_artefact(results_dir, "reference", chain)
        if path is None:
            raise ReviewCheckError(f"no E13 artefact for {chain}")
        doc = json.loads(path.read_text())
        if doc.get("run_status") != "of record":
            raise ReviewCheckError(f"{path.name} is not a run of record")
        for share in rc.SHARE_NAMES:
            ps[f"{chain}:{share}"] = float(doc["null"]["by_share"][share]["p"])
        files[chain] = path.name
    return ps, files


# ================================================================================================
# 5. Variants of the restricted arm
# ================================================================================================
def record_evidence(frame: dict, sent_registry_only=False, sig_registry_nonzero_only=False,
                    use_code=True) -> np.ndarray:
    """Pairs (over all candidates) with E_pos or a record carrying the evidence allowed."""
    m = len(frame["o_ids"])
    keep = pf.column(frame, "registry_positive") == "1"
    need = frame["need_idx"]
    for r in frame["rows"]:
        reg, zero = bool(r.get("registry")), bool(r.get("zero"))
        sent = r["class"] == aa.OWNER_SENT and (reg or not sent_registry_only)
        sig = bool(r.get("r1")) and ((reg and not zero) or not sig_registry_nonzero_only)
        code = bool(r.get("r3")) and use_code
        if sent or sig or code:
            keep[need[r["pair"]]] = True
    return keep


def only_counts(frame: dict, e_minus: np.ndarray, kept: np.ndarray) -> dict:
    """Pairs of E_minus whose only evidence is E_sent on non-registry records, and pairs whose only
    evidence is E_sig, split by the registry flag and zero value of their signed records."""
    pos = pf.column(frame, "registry_positive") == "1"
    need = frame["need_idx"]
    per: dict[int, dict] = {}
    for r in frame["rows"]:
        d = per.setdefault(int(need[r["pair"]]), {"sent_reg": False, "sent_other": False,
                                                  "sig": [], "code": False})
        if r["class"] == aa.OWNER_SENT:
            d["sent_reg" if r.get("registry") else "sent_other"] = True
        if r.get("r1"):
            d["sig"].append((bool(r.get("registry")), bool(r.get("zero"))))
        if r.get("r3"):
            d["code"] = True
    sent_other_only = sig_only = 0
    sig_split = {"registry_nonzero": 0, "registry_zero_only": 0, "other_token_only": 0,
                 "mixed": 0}
    kept_sent_other = kept_sig = 0
    for i, d in per.items():
        if not e_minus[i] or pos[i]:
            continue
        if d["sent_other"] and not (d["sent_reg"] or d["sig"] or d["code"]):
            sent_other_only += 1
            kept_sent_other += int(kept[i])
        if d["sig"] and not (d["sent_reg"] or d["sent_other"] or d["code"]):
            sig_only += 1
            kept_sig += int(kept[i])
            regs = {g for g, _ in d["sig"]}
            if regs == {False}:
                sig_split["other_token_only"] += 1
            elif any(g and not z for g, z in d["sig"]):
                sig_split["registry_nonzero"] += 1
            elif regs == {True}:
                sig_split["registry_zero_only"] += 1
            else:
                sig_split["mixed"] += 1
    return {"only_sent_on_other_tokens": sent_other_only,
            "only_sent_on_other_tokens_kept_in_output": kept_sent_other,
            "only_sig": sig_only, "only_sig_kept_in_output": kept_sig, "only_sig_split": sig_split}


def kept_mask(frame: dict, h: dict) -> np.ndarray:
    """Per candidate pair: is it a kept pair of output h?"""
    n = np.int64(frame["n_nodes"])
    codes = frame["o_ids"].astype(np.int64) * n + frame["s_ids"]
    kc = h["ko"].astype(np.int64) * n + h["ks"]
    return np.isin(codes, kc)


def variants(frame: dict, masks: dict, h: dict) -> dict:
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    e_minus = masks["E_minus"]
    rebuilt = record_evidence(frame)
    if not np.array_equal(rebuilt, e_minus):
        raise ReviewCheckError(f"per-record evidence differs from E_minus in "
                               f"{int((rebuilt != e_minus).sum())} pairs")
    kept = kept_mask(frame, h["E_minus"])
    out = {"E_minus_pairs": int(e_minus.sum()),
           "E_minus_kept": int(h["E_minus"]["summary"]["pairs_kept"]),
           "counts": only_counts(frame, e_minus, kept)}
    specs = {"V_sent_registry": {"sent_registry_only": True},
             "V_sig_registry": {"sig_registry_nonzero_only": True},
             "V_no_code": {"use_code": False}}
    for name, kw in specs.items():
        v = record_evidence(frame, **kw)
        if (v & ~e_minus).any():
            raise ReviewCheckError(f"{name} admits a pair that E_minus does not")
        hv = sa.heuristic(o[v], s[v], n)
        dropped = e_minus & ~v
        out[name] = {"pairs": int(v.sum()), "pairs_dropped": int(dropped.sum()),
                     "dropped_pairs_kept_in_E_minus_output": int((dropped & kept).sum()),
                     "output": hv["summary"],
                     "against_E_minus": sa.compare(h["E_minus"], hv, n),
                     "against_no_forged_primary": sa.compare(h["no_forged_primary"], hv, n)}
    return out


# ================================================================================================
# 6. Account abstraction
# ================================================================================================
def read_bodies(path: Path, wanted: set[str]) -> dict[str, dict]:
    out = {}
    if not path.exists():
        return out
    with open(path) as fh:
        for line in fh:
            if not line.strip():
                continue
            d = json.loads(line)
            if d.get("tx") in wanted:
                out[d["tx"]] = d
    return out


def transactions_block(recs: list[dict], bodies: dict[str, dict]) -> dict:
    no_body = type4 = entry = 0
    for r in recs:
        b = bodies.get(r["tx"])
        if b is None:
            no_body += 1
            continue
        if str(b.get("from", "")).lower() != str(r["sender"]).lower():
            raise ReviewCheckError(f"body of {r['tx']} has sender {b.get('from')}, record "
                                   f"{r['sender']}")
        type4 += int(str(b.get("type", "")).lower() == TYPE_7702)
        entry += int(str(b.get("to") or "").lower() in ENTRY_POINTS)
    return {"forged_records": len(recs), "no_body": no_body, "type_4": type4,
            "to_entry_point": entry}


def probe_heads(addresses: list[str], url: str, canary: str, call) -> dict[str, tuple[int, bytes]]:
    """One probe call: {address: (code size, first three code bytes)}, {} if refused."""
    sent = list(addresses) + [canary]
    resp = call([{"jsonrpc": "2.0", "id": "p", "method": "eth_call",
                  "params": [{"from": acct.PROBE_SENDER, "data": acct.probe_calldata(sent)},
                             "latest"]}], url)
    first = resp[0] if resp and isinstance(resp[0], dict) else {}
    if "error" in first:
        return {}
    try:
        records = acct.decode_probe(first.get("result"), len(sent))
    except (ValueError, TypeError, AttributeError):
        return {}
    if acct.probe_category(*records[-1]) != acct.PROBE_CONTRACT:
        return {}
    return dict(zip(addresses, records[:-1]))


def designators(chain: str, addresses: list[str], call=None, log=print) -> dict:
    call = call or acct._default_call
    urls = [e.url for e in acct.ENDPOINT_TABLE[chain] if e.probe]
    canary = acct.PROBE_CANARY[chain]
    got: dict[str, tuple[int, bytes]] = {}
    todo = sorted(set(addresses))
    for url in urls:
        rest = [a for a in todo if a not in got]
        for i in range(0, len(rest), PROBE_BATCH):
            got.update(probe_heads(rest[i:i + PROBE_BATCH], url, canary, call))
        log(f"{chain}: {url}: {len(got)} of {len(todo)} answered")
        if len(got) == len(todo):
            break
    held = sorted(a for a, (size, head) in got.items()
                  if size == DESIGNATOR_SIZE and head == DESIGNATOR_HEAD)
    return {"accounts": len(todo), "answered": len(got), "unanswered": len(todo) - len(got),
            "holding_designator": len(held), "endpoints": urls,
            "lookup_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "_held": held}


def account_abstraction(chain: str, frame: dict, recs: list[dict], data_dir: Path = DATA,
                        call=None, lookup=True, log=print) -> dict:
    bodies = read_bodies(data_dir / "transactions" / f"{chain}.jsonl", {r["tx"] for r in recs})
    out = {"transactions": transactions_block(recs, bodies)}
    if lookup:
        owners = sorted({r["owner"].lower() for r in recs})
        spenders = sorted({r["spender"].lower() for r in recs})
        d = designators(chain, owners + spenders, call, log)
        held = set(d.pop("_held"))
        out["designators"] = d | {"owners": len(owners), "spenders": len(spenders),
                                  "owners_holding": sum(a in held for a in owners),
                                  "spenders_holding": sum(a in held for a in spenders)}
    return out


# ================================================================================================
# 7. Degree limit, 8. labels
# ================================================================================================
def idempotence(frame: dict, h: dict) -> dict:
    n = frame["n_nodes"]
    out = {}
    for k, v in h.items():
        again = sa.heuristic(v["ko"], v["ks"], n)
        same = (np.array_equal(again["ko"], v["ko"]) and np.array_equal(again["ks"], v["ks"])
                and again["summary"]["entities"] == v["summary"]["entities"])
        out[k] = "idempotent" if same else {"pairs_kept_again": again["summary"]["pairs_kept"],
                                             "pairs_kept": v["summary"]["pairs_kept"]}
    return out


def _pinned(labels_dir: Path, dirname: str, filename: str) -> Path:
    """The label file, refused if its SHA-256 differs from the one in its SOURCE.json."""
    src = json.loads((labels_dir / dirname / "SOURCE.json").read_text())
    path = labels_dir / dirname / filename
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if src.get("sha256") and src["sha256"] != digest:
        raise ReviewCheckError(f"{path}: SHA-256 {digest} differs from SOURCE.json")
    return path


def load_labels(labels_dir: Path = LABELS) -> tuple[dict[str, str], dict]:
    """{address: first label} from eth-labels (all chains) and the arbiscan list."""
    labels_dir = Path(labels_dir)
    eth = _pinned(labels_dir, "eth-labels", "accounts.csv")
    lab: dict[str, str] = {}
    with open(eth) as fh:
        for r in csv.DictReader(fh):
            if r.get("label"):
                lab.setdefault(r["address"].lower(), r["label"])
    arb = labels_dir / "etherscan-labels" / "arbiscan_combinedAccountLabels.json"
    for k, v in json.loads(arb.read_text()).items():
        first = (v.get("labels") or [v.get("name")])[0]
        if first:
            lab.setdefault(k.lower(), first)
    return lab, {"addresses": len(lab), "labels": len(set(lab.values())),
                 "eth_labels_sha256": hashlib.sha256(eth.read_bytes()).hexdigest(),
                 "arbiscan_sha256": hashlib.sha256(arb.read_bytes()).hexdigest()}


def label_reference(frame: dict, h: dict, lab: dict[str, str]) -> dict:
    ids = {name: i for i, name in enumerate(sorted(set(lab.values())))}
    cl = np.asarray([ids.get(lab.get(a.lower(), ""), -1) for a in frame["nodes"]], np.int64)
    per = {k: rc.reference_counts(v, cl) for k, v in h.items()}
    raw_n = per["raw"]["pairs_with_both_ends_in_clusters"]
    return {"candidate_addresses_labelled": int((cl >= 0).sum()), "by_arm": per,
            "reading": "uninformative" if raw_n < MIN_REFERENCE_PAIRS else "reported",
            "threshold_pairs": MIN_REFERENCE_PAIRS}


# ================================================================================================
# Run
# ================================================================================================
def agreement_part(chain: str, frame: dict, attribution: dict, e8: dict | None
                   ) -> tuple[dict, dict, dict]:
    """The arm outputs, their check against the record and the pairwise measures (adjusted Rand
    index, pairwise precision and recall). Returns (result so far, arm masks, arm outputs)."""
    masks = rc.arm_masks(frame)
    keep = [k for k in ("raw", "no_forged", "owner_caused", "no_forged_primary", "E", "E_minus")
            if k in masks]
    masks = {k: masks[k] for k in keep}
    h = rc.outputs(frame, masks)
    record = rc.check_record(frame, h, attribution, e8)
    pairs = [("raw", "no_forged"), ("raw", "owner_caused")]
    if "E_minus" in h:
        pairs.append(("no_forged_primary", "E_minus"))
    out = {"chain": chain, "design": "docs/EXPERIMENT_REVIEW_CHECKS.md",
           "window": {"blocks": frame["window"]}, "degree_limit": sa.DEGREE_CAP,
           "checks_against_the_record": record,
           "arm_outputs": {k: v["summary"] for k, v in h.items()},
           "agreement": {f"{a}_vs_{b}": agreement(h[a], h[b]) for a, b in pairs}}
    return out, masks, h


def run(chain: str, frame: dict, attribution: dict, e8: dict | None, results_dir: Path,
        lab: dict[str, str], call=None, lookup=True, log=print) -> dict:
    n = frame["n_nodes"]
    out, masks, h = agreement_part(chain, frame, attribution, e8)
    if chain in E8_CHAINS:
        out["variants"] = variants(frame, masks, h)
    recs = rc.forged_records(frame)
    out["account_abstraction"] = account_abstraction(chain, frame, recs, call=call, lookup=lookup,
                                                     log=log)
    out["degree_limit_applied_again"] = idempotence(frame, h)
    out["labels"] = label_reference(frame, h, lab)
    out["readings"] = {"labels": out["labels"]["reading"],
                       "degree_limit": ("idempotent" if all(v == "idempotent" for v in
                                        out["degree_limit_applied_again"].values())
                                        else "not idempotent")}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chain", choices=CHAINS + AGREEMENT_ONLY_CHAINS + ("holm",))
    ap.add_argument("--results-dir", default=str(HERE.parent / "results"))
    ap.add_argument("--frame-dir", default=str(pf.FRAME_DIR))
    ap.add_argument("--no-lookup", action="store_true", help="skip the designator lookup")
    ap.add_argument("--of-record", action="store_true")
    a = ap.parse_args(argv)
    if a.of_record and a.no_lookup:
        ap.error("--of-record needs the designator lookup")
    results_dir = Path(a.results_dir)
    t0 = time.time()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    code = {p: pf.sha256_file(HERE / p) for p in
            ("review_checks.py", "reference_checks.py", "pair_frame.py", "self_authorization.py",
             "account_status.py")}
    if a.chain == "holm":
        ps, files = e13_pvalues(results_dir)
        result = {"design": "docs/EXPERIMENT_REVIEW_CHECKS.md", "level": HOLM_LEVEL,
                  "tests": len(ps), "holm": holm(ps), "inputs": files,
                  "run_status": "of record" if a.of_record else "development",
                  "manifest": {"design_sha256": pf.sha256_file(DESIGN), "code_sha256": code,
                               "inputs": {f: pf.sha256_file(results_dir / f)
                                          for f in files.values()},
                               "generated_utc": stamp}}
        name = "review_checks_holm" + ("" if a.of_record else "_DEV") + ".json"
        (results_dir / name).write_text(json.dumps(result, indent=1) + "\n")
        print(f"holm: -> {name}")
        return 0
    frame, frame_sha = pf.load(a.chain, with_e11=a.chain in E8_CHAINS,
                               frame_dir=Path(a.frame_dir), artefacts_dir=results_dir)
    ap_path = rc.find_artefact(results_dir, "approval_attribution", a.chain)
    e8_path = rc.find_artefact(results_dir, "undecided_pairs", a.chain)
    attribution = json.loads(ap_path.read_text())
    e8 = json.loads(e8_path.read_text()) if e8_path else None
    w = frame["window"]
    if a.chain in AGREEMENT_ONLY_CHAINS:
        result, _, _ = agreement_part(a.chain, frame, attribution, e8)
        result["design"] = "docs/EXPERIMENT_ETHEREUM.md"
        result["scope"] = ("the pairwise measures of docs/EXPERIMENT_REVIEW_CHECKS.md only "
                           "(docs/EXPERIMENT_ETHEREUM.md, section 3)")
        result["run_status"] = "of record" if a.of_record else "development"
        result["validation"] = {"ok": True, "checks_against_the_record": "passed"}
        result["manifest"] = {"design_sha256": pf.sha256_file(DESIGN_E18), "code_sha256": code,
                              "frame_sha256": frame_sha, "frame_artefacts": frame["artefacts"],
                              "inputs": {p.name: pf.sha256_file(p) for p in (ap_path, e8_path) if p},
                              "generated_utc": stamp}
        result["seconds"] = round(time.time() - t0, 1)
        name = (f"review_checks_{a.chain}_w{w[0]}-{w[1]}" + ("" if a.of_record else "_DEV")
                + ".json")
        (results_dir / name).write_text(json.dumps(result, indent=1, default=int) + "\n")
        print(f"{a.chain}: agreement only -> {name}")
        return 0
    lab, lab_desc = load_labels()
    result = run(a.chain, frame, attribution, e8, results_dir, lab, lookup=not a.no_lookup)
    result["labels"]["source"] = lab_desc
    ok = result["readings"]["degree_limit"] == "idempotent"
    result["run_status"] = "of record" if a.of_record else "development"
    result["validation"] = {"ok": ok, "checks_against_the_record": "passed"}
    result["manifest"] = {"design_sha256": pf.sha256_file(DESIGN), "code_sha256": code,
                          "frame_sha256": frame_sha, "frame_artefacts": frame["artefacts"],
                          "inputs": {p.name: pf.sha256_file(p) for p in (ap_path, e8_path) if p},
                          "transactions_cache_sha256": pf.sha256_file(
                              DATA / "transactions" / f"{a.chain}.jsonl"),
                          "generated_utc": stamp}
    result["seconds"] = round(time.time() - t0, 1)
    name = (f"review_checks_{a.chain}_w{w[0]}-{w[1]}" + ("" if a.of_record else "_DEV")
            + ("" if ok else "_VALIDATION_FAILED") + ".json")
    (results_dir / name).write_text(json.dumps(result, indent=1, default=int) + "\n")
    print(f"{a.chain}: {result['readings']} -> {name}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
