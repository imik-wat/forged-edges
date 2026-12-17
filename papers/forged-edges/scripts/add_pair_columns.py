#!/usr/bin/env python3
"""Columns added to the released pair lists after their release: the two-sided columns of E15 on
every chain and the sender classes of forged pairs on Base.

Purpose
-------
`export_pairs.py` wrote the pseudonymised pair lists before E15 (`two_sided.py`) ran, and on Base
without the sender classes of `forged_senders.py` (they need a scan of the whole Transfer
corpus). This script writes, per chain, a companion list `pairs_<chain>_added.csv.gz` with one
row per candidate pair, in the order of the main list and with its two pseudonym columns byte
for byte, followed by the added columns, and a sidecar `pairs_<chain>_added.json` (definitions,
counts, checks, artefacts of record). The main lists are not changed, so the SHA-256 that result
files of record give for them stay valid.

Columns
-------
ts_draws    1 if some transaction draws for the pair, else 0: the arm of E15
            (`two_sided.two_sided_mask` over the pairs of `two_sided.drawing` on the E15 pull).
ts_kept     1 if the pair is kept in the output of that arm at the limit of ten
            (`review_checks.kept_mask` on `reference_checks.outputs`), else 0.
fs_class    Base only, as in the main lists of the other chains (`export_pairs.fs_columns`).
fs_related  Base only, as in the main lists of the other chains.

How the rows are matched
------------------------
The frame of `pair_frame.load` (the rebuilt candidate pairs with addresses, a private cache) is
mapped to the rows of the main list by the pseudonyms of `export_pairs.pseudonymise` with the
release key. Every row must be found exactly once, and every column that the frame and the main
list share must agree on every row.

Checks before writing (any failure raises; nothing is written)
--------------------------------------------------------------
The main list against its sidecar (SHA-256, rows). The E15 pull against its manifest
(`two_sided.load_pull`) and against the manifest held by the two-sided artefact of record; the
registry of the pull against the one of record. The whole of `two_sided.run`, recomputed on the
frame with the account kinds and exchange list of the run, against
`results/two_sided_<chain>_w*.json` (arm size, kept pairs, output summary, comparisons, kept
pairs of each reference in the arm, the set N, counts by class), and the frame's SHA-256 and
the account kinds' SHA-256 against the ones that artefact records. The two added columns against
the same counts. On Base, the sender classes are computed by `export_pairs.fs_columns`, the
function that writes these columns on the other chains and checks them against
`forged_senders_base_w*.json`; they are kept in a private cache (no address, one class per frame
row) because the scan takes about two hours at one worker, and checked again on writing against
that artefact and against the counts of `followup_base_w*.json`. The output is scanned for
addresses (`export_pairs.assert_no_leak`).

Usage
-----
    add_pair_columns.py fs base --transfers-dir <root> [--workers 1]   # heavy, writes the cache
    add_pair_columns.py write <chain> [--out-dir <dir>]                  # needs the cache on Base

Inputs: the frames (`pair_frame.load`), the E15 pulls (`two_sided.PULL_DIR`), the account kinds
cache, the exchange list of the runs of record, the release key and main lists, the artefacts of
record in `results/`; on Base also the Transfer corpus (step `fs` only).
Outputs: `<out dir>/pairs_<chain>_added.csv.gz` and `.json` (default: the release directory of
the main lists); the private cache `<frame dir>/<chain>_fs.json` (step `fs`).
Failure modes: AddError for any check above; the errors of `pair_frame.load`,
`two_sided.load_pull` and `export_pairs.fs_columns`. Any network connection raises
(`export_pairs.forbid_network`).
Complexity: O(candidate pairs + pulled transactions) plus three runs of the heuristic; the `fs`
step is one scan of the chain's Transfer corpus (as `forged_senders.py`).
Limitations: the two-sided columns hold no transaction or count of transactions (record-level);
the order of the rows is the order of the main list, not the order of the private frame (see
`deposit_order.py` for the analyses whose draws depend on it).
Dependencies: numpy, pyarrow, scipy; the scripts named above.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import approval_attribution as aa  # noqa: E402
import export_pairs as xp  # noqa: E402
import pair_frame as pf  # noqa: E402
import reference_checks as rc  # noqa: E402
import review_checks as rv  # noqa: E402
import self_authorization as sa  # noqa: E402
import two_sided as ts  # noqa: E402

CHAINS = ts.CHAINS
FS_CHAINS = ("base",)                     # chains whose main list lacks the sender classes
FS_COLUMNS = ("fs_class", "fs_related")
TS_COLUMNS = ("ts_draws", "ts_kept")
ADDED = {
    "ts_draws": "1 if some transaction draws for the pair (E15, two_sided.py): the spender sent it "
                "directly to a registry token, its input is transferFrom(owner, g, w) with w > 0, "
                "and its logs hold the Transfer of w from the owner to g by that token; else 0",
    "ts_kept": "1 if the pair is kept in the output of the two-sided arm (the pairs with ts_draws "
               "1) at the limit of ten (two_sided.py); else 0",
    "fs_class": xp.COLUMNS["fs_class"],
    "fs_related": xp.COLUMNS["fs_related"],
}
SOURCE = {
    "ts_draws": "two_sided.drawing on the E15 pull, two_sided.two_sided_mask",
    "ts_kept": "reference_checks.outputs, review_checks.kept_mask",
    "fs_class": "export_pairs.fs_columns (" + xp.COLUMN_SOURCE["fs_class"] + ")",
    "fs_related": "export_pairs.fs_columns (" + xp.COLUMN_SOURCE["fs_related"] + ")",
}
RUN_KEYS = ("chain", "window", "two_sided", "comparisons", "readings",
            "kept_pairs_of_reference_in_two_sided", "set_n", "classes", "candidate_pairs")
CODE = ("add_pair_columns.py", "two_sided.py", "export_pairs.py", "reference_checks.py",
        "review_checks.py", "forged_senders.py", "pair_frame.py")


class AddError(RuntimeError):
    """A check before writing failed; nothing was written."""


def plain(x):
    """JSON form of a value (numpy integers as int), for comparison with a result file."""
    return json.loads(json.dumps(x, default=int))


def find_artefact(results_dir: Path, stem: str, chain: str) -> Path:
    """The artefact of record of one kind: not a development run, and of record where the file
    says (`run_status`) or validated where it says (`validation.ok`)."""
    p = rc.find_artefact(Path(results_dir), stem, chain)
    if p is None:
        raise AddError(f"no {stem} artefact of record for {chain}")
    d = json.loads(p.read_text())
    v = d.get("validation")
    if ("_DEV" in p.name or d.get("run_status", "of record") != "of record"
            or (isinstance(v, dict) and v.get("ok") is not True)):
        raise AddError(f"{p.name} is not of record")
    return p


def added_stem(chain: str) -> str:
    return f"pairs_{chain}_added"


def fs_cache_path(chain: str, frame_dir: Path = pf.FRAME_DIR) -> Path:
    return Path(frame_dir) / f"{chain}_fs.json"


def write_atomic(path: Path, payload: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(payload)
    os.replace(tmp, path)


# ================================================================================================
# The main list and the mapping of its rows to the frame (pure apart from reading the list)
# ================================================================================================
def read_main(pairs_dir: Path, chain: str) -> tuple[dict, list[str], list[list[str]]]:
    """(sidecar, header, rows) of the main list, after its SHA-256 and row count are checked."""
    meta = json.loads((Path(pairs_dir) / f"pairs_{chain}.json").read_text())
    data = (Path(pairs_dir) / meta["file"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise AddError(f"{meta['file']} differs from its sidecar")
    reader = csv.reader(io.StringIO(gzip.decompress(data).decode("ascii"), newline=""))
    header = next(reader)
    rows = list(reader)
    if len(rows) != meta["rows"] or header[:2] != ["owner", "spender"]:
        raise AddError(f"{meta['file']}: rows or header differ from the sidecar")
    return meta, header, rows


def row_order(pseudo: list[str], o_ids: np.ndarray, s_ids: np.ndarray,
              rows: list[list[str]]) -> np.ndarray:
    """Frame index of every row of the main list (rows hold the owner and spender pseudonyms
    first). Raises AddError unless the rows and the frame's pairs are the same set."""
    index = {(pseudo[o], pseudo[s]): i for i, (o, s) in enumerate(zip(o_ids.tolist(), s_ids.tolist()))}
    if len(index) != len(o_ids):
        raise AddError("two frame pairs share a pseudonym pair")
    try:
        order = np.fromiter((index[(r[0], r[1])] for r in rows), np.int64, len(rows))
    except KeyError:
        raise AddError("a row of the main list is not a pair of the frame") from None
    if len(rows) != len(o_ids) or len(np.unique(order)) != len(rows):
        raise AddError("the main list and the frame are not the same set of pairs")
    return order


def shared_columns_agree(frame_columns: dict, header: list[str], rows: list[list[str]],
                         order: np.ndarray) -> list[str]:
    """Names of the columns that the frame and the main list share, each checked on every row."""
    done = []
    for k, name in enumerate(header):
        if k < 2 or name not in frame_columns:
            continue
        mine = np.asarray(frame_columns[name]).astype(str)[order]
        theirs = np.asarray([r[k] for r in rows])
        if not np.array_equal(mine, theirs):
            raise AddError(f"column {name} of the main list differs from the frame")
        done.append(name)
    if "class" not in done:
        raise AddError("the class column was not compared")
    return done


def render(rows: list[list[str]], names: list[str], values: dict[str, list[str]]) -> str:
    """CSV text: owner and spender of the main list's rows, then the added columns, row by row in
    the main list's order (values are given in that order)."""
    for name in names:
        if len(values[name]) != len(rows):
            raise AddError(f"column {name} has the wrong length")
        if any(("," in v or "\n" in v or '"' in v) for v in values[name]):
            raise AddError(f"column {name} holds a value that would need quoting")
    cols = [values[n] for n in names]
    out = [",".join(["owner", "spender", *names])]
    for k, r in enumerate(rows):
        out.append(",".join([r[0], r[1], *(c[k] for c in cols)]))
    return "\n".join(out) + "\n"


# ================================================================================================
# Two-sided columns
# ================================================================================================
def two_sided_columns(frame: dict, pairs: dict) -> tuple[np.ndarray, np.ndarray]:
    """(draws, kept) per frame row: the arm of E15 and its kept pairs at the limit of ten."""
    two = ts.two_sided_mask(frame, pairs)
    h = rc.outputs(frame, {"two_sided": two})
    return two, rv.kept_mask(frame, h["two_sided"])


def check_two_sided(chain: str, frame: dict, frame_sha: str, pairs: dict, data: dict,
                    manifest: dict, run: dict, record: dict, kinds_sha: str,
                    two: np.ndarray, kept: np.ndarray) -> list[str]:
    """Compare everything recomputed with the two-sided artefact of record; names of the checks."""
    names = []

    def need(name: str, ok: bool):
        if not ok:
            raise AddError(f"{chain}: {name} differs from the two-sided artefact of record")
        names.append(name)
    rm = record["manifest"]
    need("pull manifest", plain(manifest) == rm["pull_manifest"])
    need("frame sha256", frame_sha == rm["frame_sha256"])
    need("account kinds sha256", kinds_sha == rm["account_kinds_sha256"])
    need("transactions by reason", plain(data["by_reason"]) == record["data"]["by_reason"])
    need("drawing pairs", data["drawing_pairs"] == record["data"]["drawing_pairs"] == len(pairs))
    for k in RUN_KEYS:
        need(f"run.{k}", plain(run[k]) == record[k])
    need("ts_draws count", int(two.sum()) == record["two_sided"]["pairs"])
    need("ts_kept count", int(kept.sum()) == record["two_sided"]["kept"])
    need("ts_kept within ts_draws", not bool((kept & ~two).any()))
    cls = pf.column(frame, "class")
    by = {str(c): {"pairs": int((two & (cls == c)).sum()), "kept": int((kept & (cls == c)).sum())}
          for c in sorted(set(cls))}
    need("columns by class", by == record["classes"])
    return names


# ================================================================================================
# Sender classes on Base
# ================================================================================================
def compute_fs(chain: str, frame: dict, frame_sha: str, transfers_dir: Path,
               token_results_dir: Path, senders_path: Path, workers: int,
               frame_dir: Path = pf.FRAME_DIR) -> Path:
    """Step `fs`: the sender classes of every frame row, cached privately (no address)."""
    if chain not in FS_CHAINS:
        raise AddError(f"{chain}: the main list already holds the sender classes")
    art = json.loads(Path(senders_path).read_text())
    codes = np.asarray([aa.PAIR_CODE[c] for c in pf.column(frame, "class")], np.int64)
    checks = xp.Checks()
    cls, rel = xp.fs_columns(chain, frame["o_ids"], frame["s_ids"], frame["n_nodes"], codes,
                             frame["rows"], frame["need_idx"], Path(token_results_dir),
                             Path(transfers_dir), workers, art, checks)
    checks.raise_if_failed(chain)
    cache = {"chain": chain, "frame_sha256": frame_sha,
             "forged_senders": {"file": Path(senders_path).name,
                                "sha256": pf.sha256_file(senders_path)},
             "code_sha256": {p: pf.sha256_file(HERE / p) for p in ("export_pairs.py",
                                                                   "forged_senders.py")},
             "checks_passed": sorted(checks.items),
             "fs_class": list(cls), "fs_related": list(rel),
             "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    path = fs_cache_path(chain, frame_dir)
    write_atomic(path, (json.dumps(cache) + "\n").encode("ascii"))
    return path


def load_fs(chain: str, frame: dict, frame_sha: str, senders_path: Path, followup: dict,
            frame_dir: Path = pf.FRAME_DIR) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """(fs_class, fs_related) per frame row from the cache, and the names of the checks made."""
    cache = json.loads(fs_cache_path(chain, frame_dir).read_text())
    names = []

    def need(name: str, ok: bool):
        if not ok:
            raise AddError(f"{chain}: sender classes: {name} failed")
        names.append(f"fs: {name}")
    need("cache of this frame", cache["frame_sha256"] == frame_sha)
    need("cache of this forged_senders artefact",
         cache["forged_senders"] == {"file": Path(senders_path).name,
                                     "sha256": pf.sha256_file(senders_path)})
    cls = np.asarray(cache["fs_class"], dtype=object)
    rel = np.asarray(cache["fs_related"], dtype=object)
    need("one value per frame row", len(cls) == len(rel) == len(frame["o_ids"]))
    forged = pf.column(frame, "class") == aa.FORGED
    need("classes exactly on the forged pairs", np.array_equal(forged, cls != ""))
    need("relation exactly on the forged pairs", np.array_equal(forged, rel != ""))
    need("class values", set(cls[forged].tolist()) <= set(xp.FS_CLASSES))
    need("relation values", set(rel[forged].tolist()) <= {"0", "1"})
    need("related class implies the relation",
         not bool(((cls == "related") & (rel != "1")).any()))
    need("other class implies no relation",
         not bool(((cls == "other") & (rel != "0")).any()))
    art = json.loads(Path(senders_path).read_text())
    by_class = Counter(cls[forged].tolist())
    want = art["description"]["all_forged_pairs"]["pairs_by_class"]
    need("pairs by class against forged_senders", {c: by_class.get(c, 0) for c in want} == want)
    need("related pairs against forged_senders",
         int((rel[forged] == "1").sum()) == art["description"]["all_forged_pairs"]["pairs_related"])
    rf = followup["related"]
    need("pairs by class against the follow-up checks",
         dict(sorted(by_class.items())) == rf["forged_pairs_by_class"])
    o, s, n = frame["o_ids"], frame["s_ids"], frame["n_nodes"]
    outd, ind = np.bincount(o, minlength=n), np.bincount(s, minlength=n)
    in_raw = forged & (outd[o] <= sa.DEGREE_CAP) & (ind[s] <= sa.DEGREE_CAP)
    need("raw output by class against the follow-up checks",
         dict(sorted(Counter(cls[in_raw].tolist()).items())) == rf["in_the_raw_output_by_class"])
    return cls, rel, names + [f"fs (computed): {k}" for k in cache["checks_passed"]]


# ================================================================================================
# Writing
# ================================================================================================
def write_added(chain: str, main_meta: dict, rows: list[list[str]], names: list[str],
                values: dict[str, list[str]], addresses_hex: set[str], artefacts: dict,
                checks: list[str], out_dir: Path) -> tuple[Path, Path]:
    text = render(rows, names, values)
    xp.assert_no_leak(text, addresses_hex)
    data = gzip.compress(text.encode("ascii"), compresslevel=9, mtime=0)
    if gzip.decompress(data).decode("ascii") != text:
        raise AddError("the compressed list does not read back to its text")
    stem = added_stem(chain)
    meta = {
        "chain": chain, "labels": main_meta["labels"], "window": main_meta["window"],
        "file": stem + ".csv.gz", "sha256": hashlib.sha256(data).hexdigest(), "rows": len(rows),
        "adds_to": {"file": main_meta["file"], "sha256": main_meta["sha256"]},
        "order": "the rows of " + main_meta["file"] + " in its order; owner and spender are its "
                 "first two columns, byte for byte",
        "pseudonym": main_meta["pseudonym"],
        "columns": ([{"name": c, "definition": xp.COLUMNS[c], "source": xp.COLUMN_SOURCE[c]}
                     for c in ("owner", "spender")]
                    + [{"name": c, "definition": ADDED[c], "source": SOURCE[c]} for c in names]),
        "counts": {"by_column": {c: dict(sorted(Counter(values[c]).items())) for c in names}},
        "artefacts_of_record": artefacts,
        "checks_before_writing": {"passed": len(checks), "names": checks},
        "code_sha256": {p: pf.sha256_file(HERE / p) for p in CODE},
        "not_in_the_list": "the transactions that draw, their number per pair, and addresses",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    meta_text = json.dumps(meta, indent=2) + "\n"
    xp.assert_no_leak(meta_text, addresses_hex)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path, json_path = out_dir / (stem + ".csv.gz"), out_dir / (stem + ".json")
    write_atomic(csv_path, data)
    write_atomic(json_path, meta_text.encode("ascii"))
    return csv_path, json_path


def build(chain: str, results_dir: Path, pairs_dir: Path, key_path: Path, out_dir: Path,
          frame_dir: Path = pf.FRAME_DIR, pull_dir: Path = ts.PULL_DIR, log=print
          ) -> tuple[Path, Path]:
    """Step `write`: every check, then the companion list and its sidecar."""
    import account_status as acct
    import deposit_reuse as dr
    results_dir = Path(results_dir)
    frame, frame_sha = pf.load(chain, with_e11=chain in ts.E8_CHAINS, frame_dir=Path(frame_dir),
                               artefacts_dir=results_dir, log=log)
    main_meta, header, rows = read_main(Path(pairs_dir), chain)
    key = xp.load_or_create_key(Path(key_path), create=False)
    pseudo = xp.pseudonymise(key, chain, frame["nodes"])
    order = row_order(pseudo, frame["o_ids"], frame["s_ids"], rows)
    del pseudo
    checks = [f"main list: {c} agrees on every row"
              for c in shared_columns_agree(frame["columns"], header, rows, order)]
    # two-sided
    ts_path = find_artefact(results_dir, "two_sided", chain)
    record = json.loads(ts_path.read_text())
    tx, lg, manifest = ts.load_pull(chain, Path(pull_dir))
    registry = set(ts.registry_of(chain, results_dir))
    if set(manifest["registry"]) != registry:
        raise AddError("the pull used another registry")
    data = ts.drawing(tx, lg, registry)
    del tx, lg
    kinds_file = acct.CACHE_DIR / f"{chain}.json"
    kinds, _ = acct.load_cache(kinds_file)
    exch_m, _ = dr.load_exchange_addresses(chain, "dune")
    exchanges = {"0x" + bytes(r).hex() for r in np.asarray(exch_m, np.uint8)}
    run = ts.run(chain, frame, data["_pairs"], kinds, exchanges, acct.EOA_ACTIVE)
    two, kept = two_sided_columns(frame, data["_pairs"])
    checks += check_two_sided(chain, frame, frame_sha, data["_pairs"], data, manifest, run,
                              record, pf.sha256_file(kinds_file), two, kept)
    values = {"ts_draws": np.where(two, "1", "0")[order].tolist(),
              "ts_kept": np.where(kept, "1", "0")[order].tolist()}
    names = list(TS_COLUMNS)
    artefacts = {"two_sided": {"file": ts_path.name, "sha256": pf.sha256_file(ts_path)}}
    if chain in FS_CHAINS:
        if any(c in header for c in FS_COLUMNS):
            raise AddError(f"{chain}: the main list already holds sender classes")
        senders_path = find_artefact(results_dir, "forged_senders", chain)
        fu_path = find_artefact(results_dir, "followup", chain)
        cls, rel, fs_checks = load_fs(chain, frame, frame_sha, senders_path,
                                      json.loads(fu_path.read_text()), Path(frame_dir))
        checks += fs_checks
        values["fs_class"] = cls[order].tolist()
        values["fs_related"] = rel[order].tolist()
        names += list(FS_COLUMNS)
        artefacts["forged_senders"] = {"file": senders_path.name,
                                       "sha256": pf.sha256_file(senders_path)}
        artefacts["followup"] = {"file": fu_path.name, "sha256": pf.sha256_file(fu_path)}
    addresses_hex = {a[2:].lower() for a in frame["nodes"]}
    paths = write_added(chain, main_meta, rows, names, values, addresses_hex,
                        dict(sorted(artefacts.items())), checks, out_dir)
    log(f"{chain}: {len(rows):,} rows, columns {names}, {len(checks)} checks passed -> "
        f"{paths[0].name}, {paths[1].name}")
    return paths


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("step", choices=("fs", "write"))
    ap.add_argument("chain", choices=CHAINS)
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    ap.add_argument("--pairs-dir", default=str(xp.DEFAULT_OUT))
    ap.add_argument("--out-dir", default=None, help="default: --pairs-dir")
    ap.add_argument("--key", default=str(xp.DEFAULT_KEY))
    ap.add_argument("--frame-dir", default=str(pf.FRAME_DIR))
    ap.add_argument("--transfers-dir", default=None,
                    help="Transfer corpus root (data/raw/hypersync); step fs only")
    ap.add_argument("--token-results-dir", default=str(xp.REPO / "results"))
    ap.add_argument("--workers", type=int, default=1)
    a = ap.parse_args(argv)
    xp.forbid_network()
    if a.step == "fs":
        if not a.transfers_dir:
            ap.error("step fs needs --transfers-dir")
        frame, frame_sha = pf.load(a.chain, with_e11=a.chain in ts.E8_CHAINS,
                                   frame_dir=Path(a.frame_dir), artefacts_dir=Path(a.results_dir))
        path = compute_fs(a.chain, frame, frame_sha, Path(a.transfers_dir) / a.chain,
                          Path(a.token_results_dir),
                          find_artefact(Path(a.results_dir), "forged_senders", a.chain),
                          a.workers, Path(a.frame_dir))
        print(f"{a.chain}: sender classes cached in {path}")
        return 0
    build(a.chain, Path(a.results_dir), Path(a.pairs_dir), Path(a.key),
          Path(a.out_dir or a.pairs_dir), Path(a.frame_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
