"""Content guard for append-only scratch files: what is read back must be what was written.

Purpose. The scans write fixed-width records to scratch files (one per partition and writer) and
read them back in a later step. On 24 November 2026 a check of E10's scratch files on the external
exFAT drive found one file whose bytes over one 512 KiB allocation cluster read back different from
those written (partly zeros, partly other data), with the file size correct and no error from the
system. A size check cannot see that; this guard can.

Architecture. Every append of a byte block to `<name>.bin` adds one line to `<name>.dig` beside it:
the byte offset of the block, its length and its SHA-256. `verify` takes the bytes of a whole file
as read and checks that the lines tile the file from offset 0 to its end and that every block's
digest matches. Any difference raises `ScratchCorruption` naming the file and the byte range; the
caller does not go on with the data.

Inputs/outputs. `append_block(path, data)`: appends `data` to `path` and its line to the digest
file; returns the offset. `verify(path, raw)`: `raw` is the file's content as read (bytes or a
contiguous uint8 array); returns the number of blocks checked.
`append_records(rec, pid, parts_dir, tag)` and `read_records(part_dir, width)` are guarded copies
of `dust_sweep.append_records` and `dust_sweep._read_records`, with the same layout
(`<parts_dir>/p<pid:04d>/<tag>.bin`, fixed-width rows). They are repeated here, not changed there,
so that `dust_sweep.py` keeps the SHA-256 that its artefacts record. `read_records` refuses a file
without a digest file: every file it reads must come from `append_records`.
Side effects: writes the data and digest files; nothing else.
Complexity: one SHA-256 pass over the data on write and on read (about 1 GB/s).
Failure modes: `ScratchCorruption` (missing or malformed digest file, blocks that do not tile the
file, a digest that differs, a file size that differs after a write). Each writer must be the
only writer of its file, as the partitioned scans guarantee (one file per writer tag).
Limitations: a digest file damaged in the same way as its data file is detected (the line no longer
parses or no longer matches), but the guard cannot repair data; the step must be run again.
Dependencies: standard library; numpy for the two record functions.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import numpy as np

DIGEST_SUFFIX = ".dig"


class ScratchCorruption(RuntimeError):
    """A scratch file read back differs from what was written to it."""


def digest_path(path: Path) -> Path:
    return Path(path).with_suffix(DIGEST_SUFFIX)


def append_block(path: Path, data: bytes) -> int:
    """Append `data` to `path` and record (offset, length, SHA-256) in its digest file."""
    path = Path(path)
    with open(path, "ab") as fh:
        offset = os.fstat(fh.fileno()).st_size
        fh.write(data)
        fh.flush()
        after = os.fstat(fh.fileno()).st_size
    if after != offset + len(data):
        raise ScratchCorruption(f"{path}: size {after} after appending {len(data)} bytes at "
                                f"{offset}")
    with open(digest_path(path), "a", encoding="ascii") as fh:
        fh.write(f"{offset} {len(data)} {hashlib.sha256(data).hexdigest()}\n")
    return offset


def verify(path: Path, raw) -> int:
    """Check the bytes of `path` as read (`raw`) against its digest file. Returns blocks checked."""
    path = Path(path)
    dig = digest_path(path)
    if not dig.exists():
        raise ScratchCorruption(f"{path}: no digest file {dig.name}")
    buf = memoryview(raw).cast("B")
    pos, n = 0, 0
    for k, line in enumerate(dig.read_text(encoding="ascii", errors="replace").splitlines()):
        parts = line.split(" ")
        try:
            if len(parts) != 3 or len(parts[2]) != 64:
                raise ValueError
            off, length, want = int(parts[0]), int(parts[1]), parts[2]
        except ValueError:
            raise ScratchCorruption(f"{dig}: line {k + 1} is malformed") from None
        if off != pos:
            raise ScratchCorruption(f"{path}: block {k + 1} starts at byte {off}, expected {pos}")
        if off + length > len(buf):
            raise ScratchCorruption(f"{path}: block {k + 1} ends at byte {off + length}, beyond "
                                    f"the {len(buf)} bytes read")
        if hashlib.sha256(buf[off:off + length]).hexdigest() != want:
            raise ScratchCorruption(f"{path}: bytes {off} to {off + length} differ from those "
                                    f"written")
        pos, n = off + length, n + 1
    if pos != len(buf):
        raise ScratchCorruption(f"{path}: {len(buf)} bytes read, {pos} recorded as written")
    return n


def append_records(rec: np.ndarray, pid: np.ndarray, parts_dir, tag) -> None:
    """Append fixed-width records (rows of `rec`, uint8) to one file per partition (`pid`) and
    writer (`tag`), each block with its digest line. Same layout as `dust_sweep.append_records`."""
    order = np.argsort(pid, kind="stable")
    rec, pid = rec[order], pid[order]
    present, starts = np.unique(pid, return_index=True)
    ends = np.append(starts[1:], len(pid))
    for p, lo, hi in zip(present.tolist(), starts.tolist(), ends.tolist()):
        d = Path(parts_dir) / f"p{p:04d}"
        d.mkdir(parents=True, exist_ok=True)
        append_block(d / f"{tag}.bin", np.ascontiguousarray(rec[lo:hi]).tobytes())


def read_records(part_dir, width: int) -> np.ndarray:
    """All records of one partition folder as an (n, width) uint8 array, every block checked
    against its digest. Raises ValueError for a file whose size is not a multiple of `width` and
    ScratchCorruption for a file without a digest file or with any difference."""
    chunks = []
    for f in sorted(Path(part_dir).glob("*.bin")):
        raw = np.fromfile(f, dtype=np.uint8)
        if raw.size % width:
            raise ValueError(f"{f} holds {raw.size} bytes, not a multiple of {width}")
        verify(f, raw)
        chunks.append(raw.reshape(-1, width))
    if not chunks:
        return np.empty((0, width), dtype=np.uint8)
    return np.concatenate(chunks) if len(chunks) > 1 else chunks[0]
