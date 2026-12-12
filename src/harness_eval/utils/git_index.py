"""Read the git index from the filesystem, without running git.

Rules that ask "is this file committed, and with which mode?" need the index.
Running ``git`` inside a scanned tree would let that tree's own configuration
act on the scan, so the index file is parsed here instead. Only the path, the
mode and the stage of each entry are read.

Anything this reader does not fully understand (a split index, a sparse
index, an unknown version, a truncated file) yields ``None``: a caller then
stays silent instead of guessing.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

_MAX_ANCESTORS = 40
_MAX_INDEX_BYTES = 256 * 1024 * 1024
_SHA256_RE = re.compile(r"^\s*objectformat\s*=\s*sha256\s*$", re.I | re.M)

MODE_FILE = 0o100644
MODE_EXECUTABLE = 0o100755
MODE_SYMLINK = 0o120000
MODE_GITLINK = 0o160000
_MODE_SPARSE_DIR = 0o040000


def find_worktree(start: Path) -> tuple[Path, Path] | None:
    """``(worktree root, git directory)`` of the checkout that holds *start*.

    Follows a ``.git`` file (a linked worktree or a submodule) to the directory
    it names. Paths are made absolute but symlinks are not resolved, so a path
    relative to the returned root is the path git itself records.
    """
    cur = Path(os.path.abspath(start))
    if not cur.is_dir():
        cur = cur.parent
    for _ in range(_MAX_ANCESTORS):
        candidate = cur / ".git"
        if candidate.is_dir():
            return cur, candidate
        if candidate.is_file():
            try:
                text = candidate.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return None
            if not text.startswith("gitdir:"):
                return None
            target = Path(text[len("gitdir:") :].strip())
            git_dir = target if target.is_absolute() else Path(os.path.abspath(cur / target))
            return (cur, git_dir) if git_dir.is_dir() else None
        if cur.parent == cur:
            return None
        cur = cur.parent
    return None


def _hash_len(git_dir: Path) -> int:
    for config_dir in (git_dir, git_dir.parent.parent):  # a linked worktree shares the config
        try:
            text = (config_dir / "config").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        return 32 if _SHA256_RE.search(text) else 20
    return 20


def parse_index(data: bytes, hash_len: int = 20) -> dict[str, int] | None:
    """``{path: mode}`` for every entry of an index file, or None when the file
    is not an index this reader understands. Paths are POSIX, relative to the
    worktree root. A path with unmerged stages appears once."""
    try:
        return _parse(data, hash_len)
    except (IndexError, struct.error, ValueError):
        return None


def _parse(data: bytes, hash_len: int) -> dict[str, int] | None:
    if len(data) < 12 + hash_len or data[:4] != b"DIRC":
        return None
    version, count = struct.unpack_from(">II", data, 4)
    if version not in (2, 3, 4):
        return None
    end = len(data) - hash_len  # the trailing checksum
    fixed = 40 + hash_len + 2
    pos = 12
    modes: dict[str, int] = {}
    previous = b""
    for _ in range(count):
        start = pos
        if pos + fixed > end:
            return None
        mode = struct.unpack_from(">I", data, pos + 24)[0]
        flags = struct.unpack_from(">H", data, pos + 40 + hash_len)[0]
        pos += fixed
        if version >= 3 and flags & 0x4000:
            pos += 2  # extended flags
        if version == 4:
            strip, pos = _varint(data, pos)
            nul = data.index(b"\0", pos, end)
            if strip > len(previous):
                return None
            name = previous[: len(previous) - strip] + data[pos:nul]
            pos = nul + 1
        else:
            nul = data.index(b"\0", pos, end)
            name = data[pos:nul]
            # 1 to 8 NUL bytes pad the entry to a multiple of eight.
            pos = start + ((nul - start) // 8 + 1) * 8
        if not name or mode == _MODE_SPARSE_DIR:
            return None  # a sparse index stands a directory in for its files
        previous = name
        modes[name.decode("utf-8", "surrogateescape")] = mode
    while pos < end:  # extensions
        if pos + 8 > end:
            return None
        signature = data[pos : pos + 4]
        size = struct.unpack_from(">I", data, pos + 4)[0]
        if signature in (b"link", b"sdir"):
            return None  # split index, sparse index: entries live elsewhere
        pos += 8 + size
    return modes if pos == end else None


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    byte = data[pos]
    pos += 1
    value = byte & 0x7F
    while byte & 0x80:
        byte = data[pos]
        pos += 1
        value = ((value + 1) << 7) | (byte & 0x7F)
    return value, pos


def build_index(modes: Mapping[str, int]) -> bytes:
    """A version-2 index that records *modes* (object ids are zero). It exists
    so a tree exported from git can carry the modes git had for its files."""
    out = bytearray(b"DIRC" + struct.pack(">II", 2, len(modes)))
    for name, mode in sorted((p.encode("utf-8", "surrogateescape"), m) for p, m in modes.items()):
        entry = bytearray(struct.pack(">10I", 0, 0, 0, 0, 0, 0, mode, 0, 0, 0))
        entry += b"\0" * 20
        entry += struct.pack(">H", min(len(name), 0xFFF))
        entry += name
        entry += b"\0" * (8 - len(entry) % 8)
        out += entry
    out += hashlib.sha1(out, usedforsecurity=False).digest()
    return bytes(out)


@dataclass(frozen=True)
class GitView:
    """What the index of one checkout says about its files."""

    root: Path
    modes: Mapping[str, int]

    def relative(self, path: Path) -> str | None:
        """*path* as the index would name it, or None when that cannot be told:
        the path is outside the checkout, or a directory on the way is a
        symlink (git records the link, not the files behind it)."""
        absolute = Path(os.path.abspath(path))
        try:
            rel = absolute.relative_to(self.root)
        except ValueError:
            return None
        cur = self.root
        for part in rel.parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                return None
        return rel.as_posix()

    def mode_of(self, path: Path) -> int | None:
        """The mode git records for *path*; 0 when the file is not in the index;
        None when it cannot be told."""
        rel = self.relative(path)
        if rel is None:
            return None
        return self.modes.get(rel, 0)


def load_view(start: Path) -> GitView | None:
    """The index of the checkout that holds *start*, or None when there is no
    checkout or its index cannot be read."""
    found = find_worktree(start)
    if found is None:
        return None
    root, git_dir = found
    index = git_dir / "index"
    try:
        if index.stat().st_size > _MAX_INDEX_BYTES:
            return None
        data = index.read_bytes()
    except OSError:
        return None
    modes = parse_index(data, _hash_len(git_dir))
    return GitView(root=root, modes=modes) if modes is not None else None
