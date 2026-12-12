"""Materialize a scan target as it was at a git revision, for ``--since REF``.

``--since`` answers "what did this change add?": the target is scanned as
usual, then scanned again as it was at REF, and findings that already existed
at REF are dropped. This module produces the second tree.

The tree is read with git plumbing only (``rev-parse``, ``ls-tree``,
``cat-file --batch``) and written to a fresh temporary directory, so:

- the user's working tree, index and refs are never touched;
- no hook, filter driver or checkout machinery runs (blobs are copied raw);
- every git call is an argument list without a shell, and REF is resolved
  once with ``rev-parse --verify REF^{commit}``; later calls use the SHA;
- ``--exclude`` patterns (and the default credential excludes) are applied
  while extracting, so excluded files are never written to disk;
- a blob larger than ``max_file_bytes`` is not read: it becomes a sparse
  placeholder of the same size, so the scan of REF trips the same
  ``--max-file-bytes`` limit the scan of the working tree would;
- symlinks are recreated only when they resolve inside the extracted tree.

The temporary directory is removed when the context manager exits, whatever
happens inside it.
"""

from __future__ import annotations

import os
import posixpath
import shutil
import subprocess  # nosec B404  # git plumbing only: fixed argument lists, never a shell
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

# Repository-locating variables a caller (a git hook, pre-commit) may have
# exported; they would make ``git -C <target>`` look at a different repository.
_GIT_ENV_DROP = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX")
_GIT_ENV_SET = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_LITERAL_PATHSPECS": "1",  # the target path is a path, never a pathspec pattern
    "GIT_OPTIONAL_LOCKS": "0",
}
# Defense in depth: none of the commands below runs hooks or fsmonitor, and
# these settings keep it that way whatever the repository's config says.
_GIT_SAFE_CONFIG = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false")
_MAX_LINK_BYTES = 4096


class SinceRefError(Exception):
    """``--since`` cannot be honoured: not a git checkout, unknown ref, git missing."""


@dataclass(frozen=True)
class RefTree:
    """The scan target as it was at *revision*, materialized under a temp dir.

    *path* mirrors the target: a directory for a directory target (created
    empty when the target did not exist at *revision*), a file for a file
    target (absent when the file did not exist at *revision*).
    """

    ref: str
    revision: str
    path: Path


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_DROP}
    env.update(_GIT_ENV_SET)
    return env


def _git_argv(cwd: Path, args: list[str]) -> list[str]:
    return ["git", *_GIT_SAFE_CONFIG, "-C", str(cwd), *args]


def _git(cwd: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(  # nosec B603  # fixed git argv, no shell
            _git_argv(cwd, args),
            capture_output=True,
            check=False,
            env=_git_env(),
        )
    except FileNotFoundError as e:
        raise SinceRefError("--since needs the git executable on PATH") from e


def resolve_ref(target: Path, ref: str) -> tuple[Path, str, str]:
    """Return (repository top level, commit SHA of *ref*, target path relative
    to the top level in POSIX form, ``"."`` for the top level itself)."""
    if not ref or ref.startswith("-") or "\0" in ref:
        raise SinceRefError(f"--since: invalid git ref {ref!r}")
    start = target if target.is_dir() else target.parent
    top = _git(start, ["rev-parse", "--show-toplevel"])
    toplevel_text = top.stdout.decode("utf-8", "surrogateescape").strip()
    if top.returncode != 0 or not toplevel_text:
        raise SinceRefError(
            f"--since needs a git checkout: {target} is not inside a git repository"
        )
    toplevel = Path(toplevel_text).resolve()
    verified = _git(toplevel, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
    sha = verified.stdout.decode("ascii", "replace").strip()
    if verified.returncode != 0 or not sha:
        raise SinceRefError(
            f"--since: unknown git ref {ref!r} in {toplevel} (fetch it first, "
            "e.g. git fetch origin main)"
        )
    try:
        rel = target.resolve().relative_to(toplevel)
    except ValueError as e:
        raise SinceRefError(f"--since: {target} is outside the repository {toplevel}") from e
    return toplevel, sha, rel.as_posix() if rel.parts else "."


@dataclass(frozen=True)
class _Entry:
    mode: str
    sha: str
    size: int
    path: str  # relative to the repository top level, POSIX


def _list_tree(toplevel: Path, sha: str, rel: str) -> list[_Entry]:
    args = ["ls-tree", "-r", "-z", "-l", sha]
    if rel != ".":
        args += ["--", rel]
    listed = _git(toplevel, args)
    if listed.returncode != 0:
        msg = listed.stderr.decode("utf-8", "replace").strip()
        raise SinceRefError(f"--since: cannot list {rel} at {sha[:12]}: {msg}")
    entries: list[_Entry] = []
    for record in listed.stdout.split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        fields = meta.split()
        if len(fields) != 4 or fields[1] != b"blob":
            continue  # submodules (type commit) have no content here
        mode, _, obj, size = (f.decode("ascii", "replace") for f in fields)
        entries.append(
            _Entry(
                mode=mode,
                sha=obj,
                size=int(size) if size.isdigit() else 0,
                path=raw_path.decode("utf-8", "surrogateescape"),
            )
        )
    return entries


def _read_blob(out: IO[bytes], dest: IO[bytes] | None) -> bytes:
    """Read one ``cat-file --batch`` record; stream it to *dest* or return it."""
    header = out.readline().split()
    if len(header) != 3 or header[1] != b"blob":
        raise SinceRefError("--since: unexpected output from git cat-file")
    remaining = int(header[2])
    kept = bytearray()
    while remaining:
        chunk = out.read(min(remaining, 1 << 20))
        if not chunk:
            raise SinceRefError("--since: git cat-file output ended early")
        remaining -= len(chunk)
        if dest is not None:
            dest.write(chunk)
        elif len(kept) < _MAX_LINK_BYTES:
            kept.extend(chunk)
    out.read(1)  # the newline that ends every record
    return bytes(kept)


def _dest_for(root: Path, path: str) -> Path | None:
    from harness_eval.utils.paths import safe_join

    return safe_join(root, path)


def _extract(
    toplevel: Path,
    root: Path,
    target_root: Path,
    entries: list[_Entry],
    exclude: tuple[str, ...],
    max_file_bytes: int,
    scratch: Path,
) -> None:
    from harness_eval.core.setup import matches_exclude

    target_resolved = target_root.resolve()
    files: list[tuple[_Entry, Path]] = []
    links: list[tuple[_Entry, Path]] = []
    for entry in entries:
        dest = _dest_for(root, entry.path)
        if dest is None or matches_exclude(str(dest), target_resolved, exclude):
            continue
        if entry.mode == "120000":
            links.append((entry, dest))
        elif entry.size > max_file_bytes:
            # Never read it: the scan's own --max-file-bytes check sees the size.
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("wb") as fh:
                fh.truncate(entry.size)
        else:
            files.append((entry, dest))

    wanted = files + links
    if not wanted:
        return
    requests = scratch / "requests"
    requests.write_text("".join(f"{e.sha}\n" for e, _ in wanted), encoding="ascii")
    link_targets: list[tuple[Path, str, str]] = []
    with (
        requests.open("rb") as stdin,
        subprocess.Popen(  # nosec B603  # fixed git argv, no shell
            _git_argv(toplevel, ["cat-file", "--batch"]),
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_git_env(),
        ) as proc,
    ):
        out = proc.stdout
        if out is None:  # stdout=PIPE above; keeps the type checker honest
            raise SinceRefError("--since: git cat-file has no output pipe")
        try:
            for _entry, dest in files:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("wb") as fh:
                    _read_blob(out, fh)
            for entry, dest in links:
                text = _read_blob(out, None).decode("utf-8", "surrogateescape")
                link_targets.append((dest, entry.path, text))
        finally:
            out.close()
            proc.wait()
    _make_links(root, link_targets)


def _make_links(root: Path, links: list[tuple[Path, str, str]]) -> None:
    """Recreate symlinks that stay inside *root*; drop any that would escape."""
    root_resolved = root.resolve()
    made: list[Path] = []
    for dest, repo_path, link_target in links:
        if not link_target or link_target.startswith("/") or "\0" in link_target:
            continue
        lexical = posixpath.normpath(posixpath.join(posixpath.dirname(repo_path), link_target))
        if lexical == ".." or lexical.startswith("../"):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            dest.symlink_to(link_target)
        except OSError:
            continue
        made.append(dest)
    # A chain of links can escape even when each one looks local; check the
    # real resolution and drop offenders until nothing changes.
    changed = True
    while changed:
        changed = False
        for link in list(made):
            if not link.resolve().is_relative_to(root_resolved):
                link.unlink()
                made.remove(link)
                changed = True


def _write_index(root: Path, entries: list[_Entry]) -> None:
    """Record the modes git had for the exported files, as a ``.git/index``.

    The export writes file contents only. Rules that read the index (is a
    script tracked, is it executable) would otherwise see no checkout in the
    copy and report nothing there, and every finding of theirs on the target
    would count as new."""
    from harness_eval.utils.git_index import build_index

    git_dir = root / ".git"
    try:
        git_dir.mkdir(exist_ok=True)
        (git_dir / "index").write_bytes(build_index({e.path: int(e.mode, 8) for e in entries}))
    except (OSError, ValueError):
        return


@contextmanager
def tree_at_ref(
    target: Path,
    ref: str,
    *,
    exclude: tuple[str, ...] = (),
    max_file_bytes: int | None = None,
) -> Iterator[RefTree]:
    """Yield the scan *target* as it was at git *ref*, in a temporary directory.

    Raises ``SinceRefError`` when *target* is not inside a git repository, git
    is missing, or *ref* does not name a commit.
    """
    from harness_eval.core.setup import merge_scan_excludes
    from harness_eval.core.types import ScanLimits

    limit = ScanLimits.max_file_bytes if max_file_bytes is None else max_file_bytes
    toplevel, sha, rel = resolve_ref(target, ref)
    entries = _list_tree(toplevel, sha, rel)
    tmp = Path(tempfile.mkdtemp(prefix="harness-eval-since-"))
    try:
        # Name the copy after the repository so the root's basename matches.
        root = tmp / (toplevel.name or "repo")
        root.mkdir()
        target_root = root if rel == "." else root / rel
        scratch = tmp / "scratch"
        scratch.mkdir()
        _extract(
            toplevel,
            root,
            target_root if target.is_dir() else target_root.parent,
            entries,
            merge_scan_excludes(exclude),
            limit,
            scratch,
        )
        if target.is_dir():
            target_root.mkdir(parents=True, exist_ok=True)
        _write_index(root, entries)
        yield RefTree(ref=ref, revision=sha, path=target_root)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def since_summary(ref_tree: RefTree, suppressed: int) -> dict[str, Any]:
    """The ``since`` block of JSON and SARIF output."""
    return {"ref": ref_tree.ref, "revision": ref_tree.revision, "suppressed": suppressed}


def since_terminal_line(summary: dict[str, Any]) -> str:
    return (
        f"Since {summary['ref']} ({str(summary['revision'])[:12]}): "
        f"{summary['suppressed']} pre-existing finding(s) hidden"
    )


__all__ = [
    "RefTree",
    "SinceRefError",
    "resolve_ref",
    "since_summary",
    "since_terminal_line",
    "tree_at_ref",
]
