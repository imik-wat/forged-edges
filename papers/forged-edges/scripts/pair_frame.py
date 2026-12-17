#!/usr/bin/env python3
"""The candidate pairs of the self-authorization heuristic with every column of record, rebuilt once
per chain and kept in a private cache, for the offline analyses of E12 (`own_accounts.py`) and E13
(`reference_checks.py`).

Purpose
-------
`export_pairs.rebuild` rebuilds the candidate pairs, their classes and the columns of E8, W1 and
E11 from the Approval window and the caches, and checks each against its artefact of record. It
takes two or three passes over the Approval window. This module runs it once per chain and keeps
the result (addresses included) in a file outside the repository, so that the two analyses read
the same frame.

Cache
-----
`<frame dir>/<chain>[_<labels>][_e11].pkl` with a sidecar `.json` that records the inputs: the
SHA-256 of every artefact of record the rebuild used and of the scripts it runs. On load the
inputs are recomputed; any difference rebuilds the frame. The frame's own SHA-256 is returned so
that a result file can record which frame it read. The pickle is written by this module only and
read only from that directory.

Frame
-----
chain, labels, window; `nodes` (0x addresses), `node_matrix` ((n, 20) uint8); `o_ids`, `s_ids`,
`n_nodes`; `columns` (as in the released pair lists); `rows` (the Approval records of the pairs
without a positive registry record, with class, sender and the flags R1 and R3 where E8 ran);
`need_idx` (the index of each such pair among the candidate pairs); `not_spender` (labelled
exchanges, by the exchange list of the run); `artefacts` (name -> file name and SHA-256); the
number of checks that passed.

Failure modes: everything `export_pairs.rebuild` raises (it checks every column against its
artefact); a frame file whose digest differs from its sidecar (FrameError).
Dependencies: numpy, pyarrow, scipy; `export_pairs` and the scripts it imports.
"""
from __future__ import annotations

import hashlib
import json
import os
import pickle
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import account_status as acct  # noqa: E402
import export_pairs as xp  # noqa: E402

sa, dr = xp.sa, xp.dr
FRAME_DIR = Path("/Volumes/Crucial X9/forged_edges_runs/frames")
CODE = ("export_pairs.py", "self_authorization.py", "approval_attribution.py",
        "limit_sensitivity.py", "undecided_pairs.py", "evidence_kinds.py", "defence_baselines.py",
        "account_status.py", "deposit_reuse.py", "special_accounts.py", "pair_frame.py")
ROW_KEYS = ("pair", "owner", "spender", "token", "registry", "zero", "tx", "class", "sender",
            "block", "log_index", "token_class", "r1", "r3")


class FrameError(RuntimeError):
    """The cached frame does not match its record."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def code_digests(here: Path = HERE) -> dict:
    return {name: sha256_file(here / name) for name in CODE}


def stem(chain: str, labels: str, with_e11: bool) -> str:
    return chain + ("" if labels == "dune" else f"_{labels}") + ("_e11" if with_e11 else "")


def from_rebuilt(rebuilt: dict, not_spender: np.ndarray) -> dict:
    """The frame from the output of `export_pairs.rebuild` (records trimmed to ROW_KEYS)."""
    rows = [{k: r.get(k) for k in ROW_KEYS} for r in rebuilt["rows"]]
    return {"chain": rebuilt["chain"], "labels": rebuilt["labels"], "window": rebuilt["window"],
            "nodes": rebuilt["nodes"], "node_matrix": np.asarray(rebuilt["node_matrix"]),
            "o_ids": np.asarray(rebuilt["o_ids"], np.int64),
            "s_ids": np.asarray(rebuilt["s_ids"], np.int64),
            "n_nodes": len(rebuilt["nodes"]), "columns": rebuilt["columns"], "rows": rows,
            "need_idx": np.asarray(rebuilt["need_idx"], np.int64),
            "not_spender": np.asarray(not_spender, bool),
            "artefacts": {k: {"file": Path(p).name, "sha256": sha256_file(p)}
                          for k, p in sorted(rebuilt["artefacts"].items())},
            "checks_passed": sum(bool(v) for v in rebuilt["checks"].values()),
            "left_out": rebuilt["left_out"]}


def inputs_of(frame_or_record: dict, artefacts_dir: Path, with_e11: bool) -> dict:
    return {"artefacts": {k: sha256_file(Path(artefacts_dir) / v["file"])
                          for k, v in frame_or_record["artefacts"].items()},
            "code": code_digests(), "with_e11": with_e11}


def load(chain: str, labels: str = "dune", with_e11: bool = False,
         frame_dir: Path = FRAME_DIR, approvals_dir: Path = sa.DEFAULT_APPROVALS,
         token_results_dir: Path = xp.REPO / "results", artefacts_dir: Path = HERE.parent / "results",
         cache_dir: Path = HERE.parent / "data", workers: int = xp.DEFAULT_WORKERS,
         labels_dir: Path = dr.LABELS_DIR, log=print) -> tuple[dict, str]:
    """(frame, its SHA-256). Rebuilds when the cache is absent or its inputs changed."""
    frame_dir = Path(frame_dir)
    path = frame_dir / (stem(chain, labels, with_e11) + ".pkl")
    side = path.with_suffix(".json")
    if path.exists() and side.exists():
        rec = json.loads(side.read_text())
        digest = sha256_file(path)
        if digest != rec["sha256"]:
            raise FrameError(f"{path}: digest {digest} differs from its record {rec['sha256']}")
        if inputs_of(rec, artefacts_dir, with_e11) == rec["inputs"]:
            with open(path, "rb") as fh:
                frame = pickle.load(fh)
            log(f"{chain}: frame read from {path}")
            return frame, digest
        log(f"{chain}: inputs of the cached frame changed; rebuilding")

    def status_fn(addresses):
        return acct.resolve(addresses, chain, offline=True, log=lambda *_: None)

    xp.forbid_network()
    try:
        rebuilt = xp.rebuild(chain, Path(approvals_dir) / chain, Path(token_results_dir),
                             Path(artefacts_dir), Path(cache_dir), status_fn, labels, workers,
                             labels_dir=Path(labels_dir), with_e11=with_e11, log=log)
    finally:
        allow_network()
    exch, _ = dr.load_exchange_addresses(chain, labels, Path(labels_dir))
    nm = np.asarray(rebuilt["node_matrix"])
    not_spender = dr.rows_in(nm, exch) if len(exch) and len(nm) else np.zeros(len(nm), bool)
    frame = from_rebuilt(rebuilt, not_spender)
    frame_dir.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as fh:
        pickle.dump(frame, fh, protocol=5)
    os.replace(tmp, path)
    digest = sha256_file(path)
    rec = {"sha256": digest, "artefacts": frame["artefacts"],
           "inputs": inputs_of(frame, artefacts_dir, with_e11)}
    side.write_text(json.dumps(rec, indent=2) + "\n")
    log(f"{chain}: frame written to {path} ({len(frame['o_ids']):,} pairs)")
    return frame, digest


import socket as _socket

_SOCKET = {"connect": _socket.socket.connect, "connect_ex": _socket.socket.connect_ex,
           "create_connection": _socket.create_connection, "getaddrinfo": _socket.getaddrinfo}


def allow_network() -> None:
    """Undo `export_pairs.forbid_network` (a later step of a script may need the network)."""
    _socket.socket.connect = _SOCKET["connect"]                 # type: ignore[assignment]
    _socket.socket.connect_ex = _SOCKET["connect_ex"]           # type: ignore[assignment]
    _socket.create_connection = _SOCKET["create_connection"]    # type: ignore[assignment]
    _socket.getaddrinfo = _SOCKET["getaddrinfo"]                # type: ignore[assignment]


def column(frame: dict, name: str) -> np.ndarray:
    """A column of the frame as a numpy array of str; KeyError if the chain lacks it."""
    return np.asarray(frame["columns"][name])


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Build or check the cached frame of a chain.")
    ap.add_argument("chain", choices=xp.CHAINS)
    ap.add_argument("--e11", action="store_true", help="with the columns of E11")
    ap.add_argument("--workers", type=int, default=xp.DEFAULT_WORKERS)
    a = ap.parse_args(argv)
    frame, digest = load(a.chain, with_e11=a.e11, workers=a.workers)
    print(f"{a.chain}: {len(frame['o_ids']):,} pairs, {frame['n_nodes']:,} addresses, "
          f"{frame['checks_passed']} checks, sha256 {digest[:16]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
