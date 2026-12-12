"""Fetch a setup that is not a local directory into a temporary directory.

A scan target can be a local directory, a local ``.zip`` file, an
``https://`` URL ending in ``.zip``, or an ``https://`` Git URL. The last
three are copied into a fresh temporary directory that is removed when the
scan ends, so a skill can be checked before it lands in a project.

Nothing from the downloaded content is ever run. Git is called with an
argument list (no shell), with every transport but HTTPS disabled, hooks
pointed at the null device, submodules off and symlinks checked out as plain
files. Zip members are validated before a byte is written: no absolute
paths, no ``..``, no symlinks, and the scan limits apply to the declared
sizes and to the bytes actually written.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess  # nosec B404  # git runs with an argument list, never a shell
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from harness_eval.core.types import ScanLimitExceeded, ScanLimits
from harness_eval.utils.paths import safe_join

if TYPE_CHECKING:
    import urllib.request
    import zipfile

# urllib.request, ssl and zipfile are imported where they are used: every CLI
# command imports this module, and only a URL or zip target needs them.

GIT_TIMEOUT_SECONDS = 300
DOWNLOAD_TIMEOUT_SECONDS = 30  # each socket operation
DOWNLOAD_DEADLINE_SECONDS = 300  # the whole download
_CHUNK = 64 * 1024

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_TRANSPORT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*::")  # git's <transport>::<address>
_SCP_RE = re.compile(r"^[^/\\]+@[^/\\:]+:")  # git@host:owner/repo
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

# Settings for every clone. ``-c`` on the command line outranks any config,
# and GIT_ALLOW_PROTOCOL (set in _git_env) outranks ``protocol.allow``.
_GIT_SAFE_CONFIG: tuple[str, ...] = (
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.https.allow=always",
    "-c",
    f"core.hooksPath={os.devnull}",
    "-c",
    "core.symlinks=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "submodule.recurse=false",
    "-c",
    "http.lowSpeedLimit=1024",
    "-c",
    "http.lowSpeedTime=60",
)

# Variables that would point git at another repository than the new clone.
_GIT_LOCATION_ENV = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_TEMPLATE_DIR",
    }
)

TargetKind = Literal["local", "git", "zip", "zip-url"]
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class RemoteTargetError(Exception):
    """The target is not allowed, or could not be fetched or unpacked."""


def looks_like_url(target: str) -> bool:
    """True for ``scheme://...`` and git's ``transport::address`` forms."""
    return bool(_SCHEME_RE.match(target) or _TRANSPORT_RE.match(target))


def looks_like_scp(target: str) -> bool:
    """True for git's scp-like ``user@host:path`` form (SSH)."""
    return bool(_SCP_RE.match(target))


def validate_https_url(url: str) -> str:
    """Return *url* if it is a plain ``https://`` URL, else raise RemoteTargetError."""
    if not _SCHEME_RE.match(url):
        prefix = url.split("::", 1)[0] + "::" if _TRANSPORT_RE.match(url) else url
        raise RemoteTargetError(f"only https:// URLs are supported, not {prefix!r}")
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise RemoteTargetError(f"only https:// URLs are supported, not {parts.scheme}://")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise RemoteTargetError("the URL contains whitespace or control characters")
    if not parts.hostname:
        raise RemoteTargetError(f"the URL has no host: {url}")
    if parts.username or parts.password:
        raise RemoteTargetError(
            "credentials in the URL are not supported (they would end up in the report)"
        )
    if parts.fragment:
        raise RemoteTargetError(
            "URL fragments are not supported; use --subdir to scan a directory inside the target"
        )
    return url


def target_kind(target: str) -> TargetKind:
    """Classify a scan target without touching the network."""
    if looks_like_url(target):
        return "zip-url" if urlsplit(target).path.lower().endswith(".zip") else "git"
    if target.lower().endswith(".zip") and Path(target).is_file():
        return "zip"
    return "local"


@dataclass(frozen=True)
class ScanTarget:
    """Where a scan reads from, and what its report calls it."""

    path: Path  # the directory (or file) to scan
    label: str  # what reports show: the path, URL or zip name as given
    kind: TargetKind
    fetch_root: Path | None = None  # top of the fetched tree
    workdir: Path | None = None  # the temporary directory holding it
    skipped: tuple[str, ...] = field(default=())  # zip members not extracted

    @property
    def is_remote(self) -> bool:
        return self.kind != "local"

    @property
    def setup_name(self) -> str:
        return self.label if self.is_remote else self.path.name

    def display_path(self, value: str) -> str:
        """*value* with the temporary directory removed: a file inside the
        fetched tree becomes relative to the scanned root."""
        if not self.is_remote:
            return value
        candidate = Path(value)
        if candidate.is_absolute():
            for root in (self.path, self.fetch_root):
                if root is not None and candidate.is_relative_to(root):
                    return candidate.relative_to(root).as_posix()
        return self.scrub(value)

    def scrub(self, text: str) -> str:
        """Replace every mention of the temporary directory in *text*."""
        if not self.is_remote:
            return text
        for root in (self.path, self.fetch_root):
            if root is not None:
                text = text.replace(f"{root}{os.sep}", "")
        if self.workdir is not None:
            text = text.replace(str(self.workdir), self.label)
        return text


def _safe_dir_name(raw: str, fallback: str) -> str:
    name = _SAFE_NAME_RE.sub("-", raw).strip(".-")
    return name or fallback


def _repo_dir_name(url: str) -> str:
    last = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
    if last.lower().endswith(".git"):
        last = last[:-4]
    return _safe_dir_name(last, "repo")


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_LOCATION_ENV}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ALLOW_PROTOCOL"] = "https"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    return env


def clone_repo(
    url: str,
    dest: Path,
    *,
    runner: Runner | None = None,
    timeout: float = GIT_TIMEOUT_SECONDS,
) -> None:
    """Shallow-clone the default branch of an https Git URL into *dest*."""
    validate_https_url(url)
    git = shutil.which("git")
    if git is None:
        raise RemoteTargetError("git is not installed; it is needed to scan a Git URL")
    cmd = [
        git,
        *_GIT_SAFE_CONFIG,
        "clone",
        "--depth",
        "1",
        "--no-recurse-submodules",
        "--single-branch",
        "--no-tags",
        "--quiet",
        "--",
        url,
        str(dest),
    ]
    run = runner or subprocess.run
    try:
        proc = run(  # argument list, no shell; the URL was checked to be https
            cmd,
            env=_git_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            # git reports in UTF-8; the locale code page (Windows) may not decode it
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise RemoteTargetError(f"git clone of {url} timed out after {timeout:.0f}s") from e
    except OSError as e:
        raise RemoteTargetError(f"could not run git: {e}") from e
    if proc.returncode != 0:
        lines = (proc.stderr or "").strip().splitlines()
        detail = f": {lines[-1][:300]}" if lines else ""
        raise RemoteTargetError(f"git clone of {url} failed{detail}")
    if not dest.is_dir():
        raise RemoteTargetError(f"git clone of {url} produced no checkout")


def _check_redirect(newurl: str) -> None:
    if urlsplit(newurl).scheme.lower() != "https":
        raise RemoteTargetError(f"refusing a redirect to a non-https URL: {newurl}")


def _https_opener() -> urllib.request.OpenerDirector:
    """An opener that speaks HTTPS only (no file:, ftp:, data: or http: handlers)
    and follows a redirect only to another https URL."""
    import ssl
    import urllib.request

    class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: Any,
            code: int,
            msg: str,
            headers: Any,
            newurl: str,
        ) -> urllib.request.Request | None:
            _check_redirect(newurl)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _HttpsOnlyRedirect(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def download(
    url: str,
    dest: Path,
    *,
    max_bytes: int,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = DOWNLOAD_TIMEOUT_SECONDS,
    deadline: float = DOWNLOAD_DEADLINE_SECONDS,
) -> None:
    """Download an https URL to *dest*, stopping at *max_bytes*."""
    import urllib.error
    import urllib.request

    validate_https_url(url)
    # The scheme is checked above and redirects are held to https by the opener.
    request = urllib.request.Request(url, headers={"User-Agent": "harness-eval"})  # nosec B310
    start = time.monotonic()
    try:
        with (opener or _https_opener()).open(request, timeout=timeout) as response:
            declared = response.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > max_bytes:
                raise ScanLimitExceeded(
                    f"{url} is {declared} bytes, exceeding max_total_bytes={max_bytes}"
                )
            written = 0
            with dest.open("wb") as out:
                while chunk := response.read(_CHUNK):
                    written += len(chunk)
                    if written > max_bytes:
                        raise ScanLimitExceeded(f"{url} is larger than max_total_bytes={max_bytes}")
                    if time.monotonic() - start > deadline:
                        raise RemoteTargetError(
                            f"download of {url} took longer than {deadline:.0f}s"
                        )
                    out.write(chunk)
    except (urllib.error.URLError, OSError) as e:
        reason = getattr(e, "reason", None) or e
        raise RemoteTargetError(f"could not download {url}: {reason}") from e


def _is_symlink_member(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _check_member_name(name: str) -> None:
    unsafe = (
        not name
        or "\x00" in name
        or "\\" in name
        or name.startswith("/")
        or _DRIVE_RE.match(name) is not None
        or ".." in PurePosixPath(name).parts
    )
    if unsafe:
        raise RemoteTargetError(f"unsafe path in archive: {name!r}")


def _plan_extraction(
    zf: zipfile.ZipFile, dest: Path, limits: ScanLimits
) -> tuple[list[tuple[zipfile.ZipInfo, Path]], list[str]]:
    """Validate every member against the destination and the limits before
    anything is written. Returns (members to write, skipped symlink names)."""
    plan: list[tuple[zipfile.ZipInfo, Path]] = []
    skipped: list[str] = []
    seen: set[Path] = set()
    total = 0
    dest_resolved = dest.resolve()
    for info in zf.infolist():
        name = info.filename
        if _is_symlink_member(info):
            skipped.append(name)
            continue
        _check_member_name(name)
        target = safe_join(dest, name.rstrip("/"))
        if target is None:
            raise RemoteTargetError(f"unsafe path in archive: {name!r}")
        if info.is_dir():
            continue  # directories are created as their files are written
        if target == dest_resolved:
            raise RemoteTargetError(f"unsafe path in archive: {name!r}")
        depth = len(PurePosixPath(name).parts) - 1
        if depth > limits.max_depth:
            raise ScanLimitExceeded(
                f"{name} is nested {depth} directories deep, exceeding max_depth={limits.max_depth}"
            )
        if len(plan) + 1 > limits.max_files:
            raise ScanLimitExceeded(f"archive has more than max_files={limits.max_files} files")
        if info.file_size > limits.max_file_bytes:
            raise ScanLimitExceeded(
                f"{name} is {info.file_size} bytes, exceeding "
                f"max_file_bytes={limits.max_file_bytes}"
            )
        total += info.file_size
        if total > limits.max_total_bytes:
            raise ScanLimitExceeded(
                f"archive contents exceed max_total_bytes={limits.max_total_bytes}"
            )
        if target in seen:
            raise RemoteTargetError(f"archive has a duplicate member: {name!r}")
        seen.add(target)
        plan.append((info, target))
    return plan, skipped


def extract_zip(archive: Path, dest: Path, limits: ScanLimits) -> list[str]:
    """Extract *archive* into *dest*, refusing anything unsafe.

    Every member is checked before the first write (see ``_plan_extraction``).
    While writing, the bytes actually produced are counted against the
    declared size and the limits, so a member that inflates past what its
    header claims (a zip bomb) stops the extraction. Returns the names of the
    symlink members that were skipped.
    """
    import zipfile

    dest.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(archive) as zf:
            plan, skipped = _plan_extraction(zf, dest, limits)
            total_written = 0
            for info, target in plan:
                target.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with zf.open(info) as src, target.open("xb") as out:
                    while chunk := src.read(_CHUNK):
                        written += len(chunk)
                        total_written += len(chunk)
                        if written > info.file_size or written > limits.max_file_bytes:
                            raise ScanLimitExceeded(
                                f"{info.filename} expands past its declared size "
                                f"({info.file_size} bytes)"
                            )
                        if total_written > limits.max_total_bytes:
                            raise ScanLimitExceeded(
                                f"archive contents exceed max_total_bytes={limits.max_total_bytes}"
                            )
                        out.write(chunk)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError) as e:
        raise RemoteTargetError(f"{archive.name} is not a valid zip archive: {e}") from e
    except (RuntimeError, NotImplementedError) as e:  # encrypted or unsupported member
        raise RemoteTargetError(f"cannot extract {archive.name}: {e}") from e
    except OSError as e:
        raise RemoteTargetError(f"cannot extract {archive.name}: {e}") from e
    return skipped


def _single_top_dir(root: Path) -> Path:
    """The archive's only top-level directory, if it has nothing else."""
    entries = list(root.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return root


def _rmtree(path: Path) -> None:
    def _retry(func: Callable[[str], object], p: str, _exc: object) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_retry)
    else:
        shutil.rmtree(path, onerror=_retry)


@contextmanager
def open_scan_target(
    target: str,
    *,
    subdir: str | None = None,
    limits: ScanLimits | None = None,
    notify: Callable[[str], None] | None = None,
    runner: Runner | None = None,
    opener: urllib.request.OpenerDirector | None = None,
) -> Iterator[ScanTarget]:
    """Yield a ``ScanTarget`` for *target*; fetched content is deleted on exit.

    *subdir* names a directory inside a Git URL or zip target to scan instead
    of its root. *notify* receives progress messages (the CLI sends them to
    stderr). *runner* and *opener* replace ``subprocess.run`` and the HTTPS
    opener in tests.
    """
    kind = target_kind(target)
    if kind == "local":
        if subdir:
            raise RemoteTargetError(
                "--subdir applies to a Git URL or a .zip target; pass the directory itself"
            )
        yield ScanTarget(path=Path(target), label=target, kind="local")
        return

    applied = limits or ScanLimits()
    say = notify or (lambda _msg: None)
    workdir = Path(tempfile.mkdtemp(prefix="harness-eval-")).resolve()
    try:
        skipped: list[str] = []
        if kind == "git":
            label = validate_https_url(target)
            root = workdir / _repo_dir_name(target)
            say(f"Cloning {label} ...")
            clone_repo(target, root, runner=runner)
        else:
            if kind == "zip-url":
                label = validate_https_url(target)
                archive = workdir / "download.zip"
                stem = PurePosixPath(urlsplit(target).path).stem
                say(f"Downloading {label} ...")
                download(target, archive, max_bytes=applied.max_total_bytes, opener=opener)
            else:
                archive = Path(target)
                label = archive.name
                stem = archive.stem
            extracted = workdir / "extract" / _safe_dir_name(stem, "archive")
            skipped = extract_zip(archive, extracted, applied)
            root = _single_top_dir(extracted)
            for name in skipped:
                say(f"Skipped symlink in archive: {name}")

        scan_path = root
        if subdir:
            joined = safe_join(root, subdir)
            if joined is None or not joined.is_dir():
                raise RemoteTargetError(f"--subdir {subdir!r} is not a directory inside {label}")
            scan_path = joined
            label = f"{label} ({PurePosixPath(subdir).as_posix().strip('/')})"
        yield ScanTarget(
            path=scan_path,
            label=label,
            kind=kind,
            fetch_root=root,
            workdir=workdir,
            skipped=tuple(skipped),
        )
    finally:
        _rmtree(workdir)
