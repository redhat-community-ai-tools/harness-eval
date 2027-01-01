from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules.mcp._shared import extract_servers, parse_config
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)

_NPX_COMMANDS = {"npx", "bunx"}
_LOCAL_RUNNERS = {"tsx", "ts-node", "node", "bun"}
# uvx / pipx flags that consume the next token; the package spec is the first
# token that is neither a flag nor a flag value.
_UVX_VALUE_FLAGS = {
    "--python",
    "-p",
    "--from",
    "--with",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--constraint",
    "-c",
    "--python-preference",
    "--cache-dir",
    "--config-file",
    "--spec",
    "--pip-args",
    "--index-strategy",
    "--refresh-package",
    "--reinstall-package",
}
_UVX_COMMANDS = {"uvx"}
# uv run flags (beyond the uvx ones) whose value is not the command to run.
_UV_RUN_VALUE_FLAGS = {
    "--with-editable",
    "--with-requirements",
    "--directory",
    "--project",
    "--env-file",
    "--extra",
    "--group",
    "--only-group",
    "--no-group",
    "--package",
    "--script",
}
_PIPX_COMMAND = "pipx"
_NPX_VALUE_FLAGS = {"--registry", "--cache", "--userconfig", "--prefix", "--loglevel"}

_NPM_VERSION_RE = re.compile(
    r"[v=]?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_PYTHON_VERSION_RE = re.compile(
    r"v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*"
    r"(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?"
    r"(?:(?:[-_.]?(?:post|rev|r)[-_.]?[0-9]*)|(?:-[0-9]+))?"
    r"(?:[-_.]?dev[-_.]?[0-9]*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?",
    re.I,
)


def _is_local_spec(spec: str) -> bool:
    return spec.startswith((".", "./", "/", "file:"))


_GIT_COMMIT_FRAGMENT_RE = re.compile(r"#[0-9a-f]{40}(?:[0-9a-f]{24})?$", re.I)


def _is_npx_pinned(spec: str) -> bool:
    if _is_local_spec(spec):
        return True
    # A git spec (github:owner/repo#<commit>, git+https://…#<commit>) names one
    # commit; a branch, tag or semver range after "#" can still move.
    if ("/" in spec or ":" in spec) and _GIT_COMMIT_FRAGMENT_RE.search(spec):
        return True
    # Require an exact version, not a dist-tag or range. A scoped package starts with
    # "@", which is not a version separator, so look for "@" after position 0.
    at_idx = spec.rfind("@")
    if at_idx <= 0:
        return False
    version = spec[at_idx + 1 :]
    return _NPM_VERSION_RE.fullmatch(version) is not None


def _declared_dependencies(context: RuleContext) -> set[str]:
    """Package names in the nearest package.json (dependencies and
    devDependencies) at or above the configuration file, within the root."""
    _, path = context.source_text()
    root = context.scan_state.get("project_root")
    start = Path(path).resolve().parent if path else None
    if start is None:
        return set()
    stop = Path(root).resolve() if root else start
    names: set[str] = set()
    for d in [start, *start.parents]:
        pj = d / "package.json"
        if pj.is_file():
            try:
                data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                data = {}
            if isinstance(data, dict):
                for key in ("dependencies", "devDependencies"):
                    deps = data.get(key)
                    if isinstance(deps, dict):
                        names |= set(deps)
            break
        if d == stop:
            break
    return names


def _is_uvx_pinned(spec: str) -> bool:
    if _is_local_spec(spec):
        return True
    if spec.startswith("git+"):
        return re.search(r"@(?:[0-9a-f]{40}|[0-9a-f]{64})(?:#.*)?$", spec, re.I) is not None
    if "==" in spec:
        version = spec.split("==", 1)[1].strip()
    elif "@" in spec:
        version = spec.rsplit("@", 1)[1].strip()
    else:
        return False
    return _PYTHON_VERSION_RE.fullmatch(version) is not None


# ``docker run`` flags that consume the next token; the image is the first
# token that is neither a flag nor a flag value.
_DOCKER_VALUE_FLAGS = frozenset(
    {
        "--name",
        "--network",
        "--net",
        "--env",
        "--volume",
        "--publish",
        "--workdir",
        "--entrypoint",
        "--user",
        "--platform",
        "--label",
        "--pull",
        "--restart",
        "--memory",
        "--cpus",
        "--add-host",
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--mount",
        "--device",
        "--env-file",
        "--hostname",
        "--ipc",
        "--pid",
        "--log-driver",
        "--log-opt",
        "--health-cmd",
        "--shm-size",
        "--stop-signal",
        "--tmpfs",
        "--ulimit",
        "--gpus",
        "--runtime",
        "--sysctl",
        "--dns",
        "--expose",
        "--link",
        "--cgroup-parent",
        "--storage-opt",
        "--isolation",
        "--domainname",
        "--mac-address",
        "--group-add",
        "--volumes-from",
        "--network-alias",
        "--ip",
        "--annotation",
        "--cidfile",
        "--stop-timeout",
        "--userns",
        "--uts",
        "--cpuset-cpus",
        "--memory-swap",
        "--pids-limit",
        "--attach",
        "--detach-keys",
    }
)


def _is_docker_pinned(image: str) -> bool:
    if "@sha256:" in image:
        return True
    # A registry port is not an image tag. This rule accepts an explicit
    # non-latest tag; that is not a claim that tags are immutable digests.
    last = image.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.rsplit(":", 1)[1]
        return bool(tag) and tag.lower() != "latest"
    return False


_SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh"}
_ENV_ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# Operators that separate the simple commands of a ``sh -c`` string. A string
# with any other shell syntax around the runner is still read command by
# command; a spec that holds a variable or substitution is never judged.
_SHELL_SEPARATOR_RE = re.compile(r"&&|\|\||;|\n")
_SHELL_DYNAMIC_RE = re.compile(r"[$`]|%[A-Za-z_][A-Za-z0-9_]*%")
_MAX_UNWRAP = 4


def _base_name(command: str) -> str:
    base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith((".cmd", ".exe", ".bat")):
        base = base.rsplit(".", 1)[0]
    return base


def _shell_commands(script: str) -> list[list[str]]:
    """The simple commands of a ``sh -c`` string, each as an argv list.

    A pipeline is not split: only its first command could be the server, and
    a runner whose output is piped elsewhere is still the runner.
    """
    commands: list[list[str]] = []
    for segment in _SHELL_SEPARATOR_RE.split(script):
        segment = segment.split("|", 1)[0].strip()
        if not segment:
            continue
        try:
            argv = shlex.split(segment)
        except ValueError:
            continue  # unbalanced quotes: not something this rule can read
        if argv and argv[0] == "exec":
            argv = argv[1:]
        if argv:
            commands.append(argv)
    return commands


def _unwrap(parts: list[str], depth: int = 0) -> list[list[str]]:
    """Argv lists a launch command really runs, with launcher wrappers removed.

    ``cmd /c npx …`` (the usual Windows form), ``env VAR=1 npx …`` and
    ``sh -c "npx …"`` all start the same package runner as ``npx …``. A
    command that is not a wrapper comes back unchanged.
    """
    if not parts or depth > _MAX_UNWRAP:
        return [parts] if parts else []
    base = _base_name(parts[0])
    rest = parts[1:]
    if base == "cmd":
        # cmd [/d] [/s] /c <command…>
        for i, arg in enumerate(rest):
            if arg.lower() in {"/c", "/k"}:
                return _unwrap(rest[i + 1 :], depth + 1)
            if not arg.startswith("/"):
                break
        return [parts]
    if base == "env":
        i = 0
        while i < len(rest):
            arg = rest[i]
            if arg in {"-i", "--ignore-environment", "-"} or _ENV_ASSIGNMENT_RE.match(arg):
                i += 1
            elif arg in {"-u", "--unset", "-C", "--chdir"}:
                i += 2
            else:
                break
        if i < len(rest) and not rest[i].startswith("-"):
            return _unwrap(rest[i:], depth + 1)
        return [parts]
    if base in _SHELLS:
        # sh [-l] -c "<script>"; a flag cluster such as -lc counts.
        for i, arg in enumerate(rest):
            if arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
                if i + 1 < len(rest):
                    found: list[list[str]] = []
                    for argv in _shell_commands(rest[i + 1]):
                        found.extend(_unwrap(argv, depth + 1))
                    return found
                break
            if not arg.startswith("-"):
                break  # sh script.sh: a local file, not an inline command
        return [parts]
    return [parts]


def _strip_deno_subpath(spec: str) -> str:
    """``pkg@1.2.3/sub/path`` -> ``pkg@1.2.3`` (scoped names keep their slash)."""
    head, at, tail = spec.rpartition("@")
    if at and head:
        return f"{head}@{tail.split('/', 1)[0]}"
    return spec


class McpUnpinnedPackage:
    meta = RuleMeta(
        id="mcp/unpinned-package",
        tier="gating",
        effect="policy",
        default_severity=Severity.WARNING,
        fixable=False,
        description="Flag MCP servers that run unpinned third-party packages",
        category=RuleCategory.SECURITY,
        messages={
            "unpinned": (
                "MCP server '{{server}}': runs unpinned package '{{spec}}'"
                " -- declare an exact package version or a non-latest image tag;"
                " prefer an image digest for immutability."
            ),
        },
        target_type=ComponentType.MCP_CONFIG,
        default_suggestion="Pin an exact package version; for containers, prefer a content digest.",
    )

    def create(self, context: RuleContext) -> None:
        raw, path = context.source_text()
        if not raw or not raw.strip():
            return

        loc = Location(file=path)

        data, _ = parse_config(raw)

        if not isinstance(data, dict):
            return

        servers = extract_servers(data)
        if not isinstance(servers, dict):
            return

        for server_name, server_def in servers.items():
            if not isinstance(server_def, dict):
                continue
            if server_def.get("disabled") is True:
                continue  # never started, so nothing is resolved

            command_value = server_def.get("command", "")
            args = server_def.get("args", [])
            if not isinstance(args, list):
                args = []

            # OpenCode V2 stores a local command as one argv array.
            if isinstance(command_value, list):
                command = str(command_value[0]) if command_value else ""
                args = [*command_value[1:], *args]
            else:
                command = command_value if isinstance(command_value, str) else ""

            all_parts = [command] + [str(a) for a in args]
            for parts in _unwrap(all_parts):
                self._check_command(  # nosec B604 — not subprocess; shell is a domain flag
                    context, loc, server_name, parts, shell=parts != all_parts
                )

    def _check_command(
        self, context: RuleContext, loc: Location, server: str, parts: list[str], *, shell: bool
    ) -> None:
        """Dispatch one argv list to the check for its package runner.

        *shell* is true when the argv came out of a wrapper; a spec that
        still holds shell syntax (``$PKG``) is then left alone.
        """
        cmd_base = _base_name(parts[0])
        rest = parts[1:]
        if shell and any(_SHELL_DYNAMIC_RE.search(a) for a in rest):
            return

        # npx / bunx
        if cmd_base in _NPX_COMMANDS:
            self._check_npx(context, loc, server, rest, cmd_base)
        # bun x <pkg> is bunx; npm exec / npm x is npx
        elif cmd_base == "bun" and rest[:1] == ["x"]:
            self._check_npx(context, loc, server, rest[1:], "bunx")
        elif cmd_base == "npm" and rest[:1] in (["exec"], ["x"]):
            self._check_npx(context, loc, server, rest[1:], "npx")
        # pnpm dlx / yarn dlx always download; a project dependency of the
        # same name is not what runs.
        elif cmd_base in {"pnpm", "yarn"} and "dlx" in rest:
            self._check_npx(
                context, loc, server, rest[rest.index("dlx") + 1 :], cmd_base, local_deps=False
            )
        # uvx, and its long form uv tool run
        elif cmd_base in _UVX_COMMANDS:
            self._check_uvx(context, loc, server, rest)
        elif cmd_base == "uv" and rest[:2] == ["tool", "run"]:
            self._check_uvx(context, loc, server, rest[2:])
        # uv run --with <pkg>: an extra requirement outside the lockfile
        elif cmd_base == "uv" and rest[:1] == ["run"]:
            self._check_uv_run_with(context, loc, server, rest[1:])
        # pipx run
        elif cmd_base == _PIPX_COMMAND and "run" in rest:
            self._check_uvx(context, loc, server, rest[rest.index("run") + 1 :])
        # docker
        elif cmd_base == "docker" and "run" in rest:
            self._check_docker(context, loc, server, rest[rest.index("run") + 1 :])
        # deno run npm:<pkg> / jsr:<pkg>
        elif cmd_base == "deno" and rest[:1] == ["run"]:
            self._check_deno(context, loc, server, rest[1:])

    def _report(self, context: RuleContext, loc: Location, server: str, spec: str) -> None:
        context.report(
            ReportDescriptor(
                message_id="unpinned",
                data={"server": server, "spec": spec},
                location=loc,
            )
        )

    def _check_uv_run_with(
        self, context: RuleContext, loc: Location, server: str, args: list[str]
    ) -> None:
        """``uv run --with a,b …``: each requirement is resolved at start,
        outside any lockfile. ``--with-editable`` and ``--with-requirements``
        name local files and are not package specs."""
        i = 0
        while i < len(args):
            arg = args[i]
            value = None
            if arg in {"--with", "-w"} and i + 1 < len(args):
                value = args[i + 1]
                i += 1
            elif arg.startswith("--with="):
                value = arg.split("=", 1)[1]
            elif arg == "--" or not arg.startswith("-"):
                return  # the command uv runs; its arguments are not uv options
            elif arg in _UVX_VALUE_FLAGS or arg in _UV_RUN_VALUE_FLAGS:
                i += 1
            if value is not None:
                for spec in (v.strip() for v in value.split(",")):
                    if spec and not _is_uvx_pinned(spec):
                        self._report(context, loc, server, spec)
            i += 1

    def _check_deno(
        self, context: RuleContext, loc: Location, server: str, args: list[str]
    ) -> None:
        for arg in args:
            if arg.startswith("-"):
                continue
            # The first positional argument is the script; only a registry
            # specifier is a package this rule can judge.
            if arg.startswith(("npm:", "jsr:")):
                spec = _strip_deno_subpath(arg.split(":", 1)[1].lstrip("/"))
                if not _is_npx_pinned(spec):
                    self._report(context, loc, server, arg)
            return

    def _check_npx(
        self,
        context: RuleContext,
        loc: Location,
        server: str,
        args: list[str],
        cmd: str,
        *,
        local_deps: bool = True,
    ) -> None:
        declared = _declared_dependencies(context) if local_deps else set()
        # Every explicit package matters; one pinned package cannot hide a
        # second floating package. Stop at the positional command, whose
        # arguments are not npx options.
        packages: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in {"--no-install", "--offline"}:
                return
            if arg == "--":
                i += 1
                break
            if arg in _NPX_VALUE_FLAGS:
                i += 2
                continue
            if arg in {"--package", "-p"} and i + 1 < len(args):
                packages.append(args[i + 1])
                i += 2
                continue
            if arg.startswith("--package="):
                packages.append(arg.split("=", 1)[1])
            elif arg.startswith("-p") and not arg.startswith("--") and len(arg) > 2:
                packages.append(arg[2:])
            elif arg in {"--call", "-c"} or not arg.startswith("-"):
                break
            i += 1
        if packages:
            for spec in packages:
                if not _is_npx_pinned(spec):
                    context.report(
                        ReportDescriptor(
                            message_id="unpinned",
                            data={"server": server, "spec": spec},
                            location=loc,
                        )
                    )
            return
        # Find the package spec (first arg that isn't a flag)
        for arg in args[i:]:
            if arg.startswith("-"):
                continue
            spec = arg
            # A runner (tsx, ts-node, node, bun) given a file in the repository
            # executes local code; the runner is a dev tool, not the server.
            if spec in _LOCAL_RUNNERS and any(
                (a.endswith((".ts", ".js", ".mjs", ".cjs", ".py")) or "/" in a)
                and not a.startswith("-")
                for a in args[args.index(arg) + 1 :]
            ):
                return
            # Treat a bare project dependency as locally managed. An explicit
            # selector can request a different version and must still be checked.
            # This is not verification of installation or lockfile contents.
            bare = (
                "@" + spec[1:].split("@", 1)[0] if spec.startswith("@") else spec.split("@", 1)[0]
            )
            if bare == spec and bare in declared:
                return
            if not _is_npx_pinned(spec):
                context.report(
                    ReportDescriptor(
                        message_id="unpinned",
                        data={"server": server, "spec": spec},
                        location=loc,
                    )
                )
            return

    def _check_uvx(self, context: RuleContext, loc: Location, server: str, args: list[str]) -> None:
        # --from / pipx --spec identify the package, not the command name.
        # Both split and equals forms must inspect the selector itself.
        i = 0
        while i < len(args):
            arg = args[i]
            spec = None
            if arg in {"--from", "--spec"} and i + 1 < len(args):
                spec = args[i + 1]
            elif arg.startswith(("--from=", "--spec=")):
                spec = arg.split("=", 1)[1]
            elif arg == "--" and i + 1 < len(args):
                spec = args[i + 1]
            elif not arg.startswith("-"):
                spec = arg
            if spec is not None:
                if not _is_uvx_pinned(spec):
                    context.report(
                        ReportDescriptor(
                            message_id="unpinned",
                            data={"server": server, "spec": spec},
                            location=loc,
                        )
                    )
                return
            i += 2 if arg in _UVX_VALUE_FLAGS else 1

    def _check_docker(
        self, context: RuleContext, loc: Location, server: str, args: list[str]
    ) -> None:
        skip_next = False
        for arg in args:
            if skip_next:
                skip_next = False
                continue
            if arg.startswith("--") and "=" in arg:
                continue  # --name=foo style
            if arg.startswith("-") and not arg.startswith("--"):
                # Short flags: some take values (-p, -e, -v, -u, -w, -l)
                skip_next = len(arg) == 2 and arg[1] in "pevuwlhmca"
                continue
            if arg.startswith("--"):
                skip_next = arg in _DOCKER_VALUE_FLAGS
                continue
            image = arg
            if not _is_docker_pinned(image):
                context.report(
                    ReportDescriptor(
                        message_id="unpinned",
                        data={"server": server, "spec": image},
                        location=loc,
                    )
                )
            return
