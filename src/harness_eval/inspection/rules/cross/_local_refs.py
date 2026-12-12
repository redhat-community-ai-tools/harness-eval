"""The repository scripts a hooks file or an MCP configuration runs.

Two rules ask different questions about the same references (is the file
committed, can the shell execute it), so the references are collected once,
here.

A hook ``command`` is a shell line. Only tokens that
``hooks/command-script-exists`` already treats as repository script paths are
considered, and the same build-output and variable exclusions apply. An MCP
server contributes its ``command`` when that is a ``./`` or ``../`` path, and
the script arguments ``mcp/args-reference-missing-file`` checks.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from harness_eval.inspection.rules._config_fs import expand_project_vars, project_root
from harness_eval.inspection.rules.hooks.command_script_exists import _iter_commands, script_paths
from harness_eval.inspection.rules.mcp._shared import extract_servers, parse_config
from harness_eval.inspection.types import ParsedHooks, ParsedMcpConfig, RuleContext

_GENERATED_DIR_RE = re.compile(
    r"(^|/)(node_modules|dist|build|target|out|bin|venv|\.venv|\.[A-Za-z][\w.-]*)/"
)
_MCP_SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".rb", ".sh", ".php", ".pl")
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SEPARATORS = {"&&", "||", ";", "|", "&", "(", ")", "|&", ";;"}
# Words that run the command that follows them, unchanged.
_PREFIX_WORDS = {"exec", "command", "nohup", "time", "env", "then", "else", "do", "!", "{"}
_FILE_TESTS = {"-e", "-f", "-x", "-s", "-r"}


@dataclass(frozen=True)
class LocalRef:
    text: str  # the path as the configuration writes it
    path: Path  # where it resolves in the repository (it may not exist)
    # The shell (or the MCP client) executes the file itself, so the file needs
    # the executable bit and a working interpreter line.
    direct: bool
    # The command tests the file first (``[ -x ./local.sh ] && ./local.sh``):
    # it is an optional, per-machine script.
    guarded: bool


def _command_words(command: str) -> tuple[set[str], set[str]]:
    """``(words the shell executes, words a file test guards)`` of a shell line."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:
        return set(), set()
    executed: set[str] = set()
    guarded: set[str] = set()
    at_start = True
    for i, token in enumerate(tokens):
        if token in _SEPARATORS:
            at_start = True
            continue
        if token in _FILE_TESTS and i + 1 < len(tokens):
            guarded.add(tokens[i + 1])
        if not at_start:
            continue
        if _ASSIGNMENT_RE.match(token) or token in _PREFIX_WORDS:
            continue
        executed.add(token)
        at_start = False
    return executed, guarded


def _hook_refs(hooks: ParsedHooks, ceiling: Path | None) -> list[LocalRef]:
    root = project_root(Path(hooks.file_path), ceiling=ceiling)
    hooks_dir = Path(os.path.abspath(hooks.file_path)).parent
    refs: dict[str, LocalRef] = {}
    for command in _iter_commands(hooks.hooks):
        executed, guarded = _command_words(command)
        for text in script_paths(command):
            candidate = Path(expand_project_vars(text, root))
            if not candidate.is_absolute():
                beside = hooks_dir / candidate
                candidate = beside if beside.exists() else root / candidate
            known = refs.get(text)
            refs[text] = LocalRef(
                text=text,
                path=candidate,
                direct=text in executed or (known is not None and known.direct),
                guarded=text in guarded or (known is not None and known.guarded),
            )
    return list(refs.values())


def _mcp_refs(config: ParsedMcpConfig, ceiling: Path | None) -> list[LocalRef]:
    raw, file_path = config.raw_content, config.file_path
    if not raw or not raw.strip():
        return []
    data, _ = parse_config(raw)
    if not isinstance(data, dict):
        return []
    servers = extract_servers(data)
    if not isinstance(servers, dict):
        return []
    root = project_root(Path(file_path), ceiling=ceiling)
    config_dir = Path(os.path.abspath(file_path)).parent
    refs: dict[str, LocalRef] = {}

    def add(text: str, *, direct: bool) -> None:
        if "$" in text or "*" in text or _GENERATED_DIR_RE.search(text):
            return
        candidate = root / text
        if not candidate.exists() and (config_dir / text).exists():
            candidate = config_dir / text
        known = refs.get(text)
        refs[text] = LocalRef(
            text=text,
            path=candidate,
            direct=direct or (known is not None and known.direct),
            guarded=False,
        )

    for server in servers.values():
        if not isinstance(server, dict):
            continue
        command = server.get("command")
        if isinstance(command, str) and command.startswith(("./", "../")):
            add(command, direct=True)
        args = server.get("args")
        if isinstance(command, str) and command and isinstance(args, list):
            for arg in args:
                if (
                    isinstance(arg, str)
                    and arg.startswith(("./", "../"))
                    and arg.lower().endswith(_MCP_SCRIPT_SUFFIXES)
                ):
                    add(arg, direct=False)
    return list(refs.values())


def local_script_refs(context: RuleContext) -> tuple[str, list[LocalRef]]:
    """``(configuration file, script references)`` of the component being linted."""
    ceiling = context.artifacts.project_root
    hooks = context.hooks
    if hooks is not None:
        return hooks.file_path, _hook_refs(hooks, ceiling)
    config = context.mcp_config
    if config is not None:
        return config.file_path, _mcp_refs(config, ceiling)
    return "", []


def on_disk_spelling(root: Path, path: Path) -> str | None:
    """How the disk spells *path* below *root* when that differs from *path*
    only in letter case; None when the spelling is the same, when nothing on
    disk matches, or when more than one name matches a component."""
    try:
        rel = Path(os.path.abspath(path)).relative_to(Path(os.path.abspath(root)))
    except ValueError:
        return None
    cur = Path(os.path.abspath(root))
    actual: list[str] = []
    differs = False
    for part in rel.parts:
        if part in ("..", "."):
            return None
        try:
            names = os.listdir(cur)
        except OSError:
            return None
        if part in names:
            actual.append(part)
        else:
            folded = [n for n in names if n.casefold() == part.casefold()]
            if len(folded) != 1:
                return None
            actual.append(folded[0])
            differs = True
        cur = cur / actual[-1]
    return "/".join(actual) if differs else None
