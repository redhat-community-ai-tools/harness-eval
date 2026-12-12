"""Flag a slash command a context file tells the agent to invoke that does not exist.

The project's root CLAUDE.md is loaded into every session. An instruction such
as "before committing, run /lint-all" is followed on every task, and when no
command or skill of that name exists the instruction points at nothing: the
agent has to guess what was meant, or skips the step.

Reading a ``/name`` out of prose is a heuristic, so the rule is advice and
reads narrowly:

- Only the root ``CLAUDE.md`` (or ``.claude/CLAUDE.md``) is checked. A context
  file deeper in the tree is loaded on demand and is often a template.
- Only a token that directly follows a verb said of commands counts (``run
  /x``, ``then invoke `/x```, ``use /x``). A token that merely opens a list
  item is left alone, because context files also list routes and directories
  that way, and so is one after "then", "start", "launch" or "type".
- Paths, URLs, routes, dotted names, globs (``/fk-*``), ``/plugin:command``
  references, code fences, HTML comments, block quotes and quoted display text
  are skipped.
- A name the file itself opens a list item, table row or heading with is a
  term the file defines (a catalog of jobs or steps routed through one skill),
  not a dangling reference.
- A name is known when it is a command, skill or agent anywhere in the tree, a
  Claude Code built-in, a top-level entry of the repository, a well-known
  filesystem root, or prefixed with the name of a plugin the repository itself
  declares (a plugin can register commands from code).
- A repository whose settings enable plugins is skipped entirely: a plugin's
  commands are invocable by bare name and are not in the tree.

A command can also live in user-level configuration, which no repository scan
sees. The message says so, and when the repository defines no command and no
skill at all (the name has no siblings it could be missing from) the finding
is reported at info instead of warning.
"""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from harness_eval.core.types import ComponentType
from harness_eval.data import load_builtin_slash_names
from harness_eval.inspection.rules._component_index import BUILTIN_SLASH, component_index
from harness_eval.inspection.rules.content._skill_refs import iter_slash_invocations
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)
from harness_eval.utils.paths import safe_join

_BUILTINS = frozenset(load_builtin_slash_names()) | BUILTIN_SLASH

# `/tmp`, `/usr`, `/src`: a single-segment absolute path, not a command.
_FS_ROOTS = frozenset(
    {
        "app",
        "applications",
        "bin",
        "boot",
        "data",
        "dev",
        "etc",
        "home",
        "lib",
        "lib64",
        "library",
        "media",
        "mnt",
        "nix",
        "opt",
        "private",
        "proc",
        "root",
        "sbin",
        "snap",
        "src",
        "srv",
        "sys",
        "system",
        "tmp",
        "users",
        "usr",
        "var",
        "volumes",
        "workspace",
        "workspaces",
    }
)

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_NOT_NEWLINE_RE = re.compile(r"[^\n]")

# The word after the token says it is a location: "/health endpoint", "/build directory".
_LOCATION_NOUN_AFTER_RE = re.compile(
    r"[`'\")\]]*\s+(?:endpoints?|routes?|paths?|director(?:y|ies)|dirs?|folders?|pages?"
    r"|urls?|uris?|api|handlers?|mounts?|volumes?|prefix(?:es)?)\b",
    re.IGNORECASE,
)
# A line about HTTP is talking about routes: "then use /users (GET) for the list".
_HTTP_LINE_RE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD)\b"
    r"|(?i:\b(?:endpoints?|routes?|urls?|https?|curl|localhost|webhooks?)\b)"
)
# The verbs that are said of a command. The shared extractor also accepts
# "then", "start", "launch" and "type", which in a context file are as often
# said of a route or an app ("then /metrics gets scraped", "start /dashboard").
_COMMAND_VERB_BEFORE_RE = re.compile(
    r"\b(?:run(?:ning|s)?|invoke[sd]?|invoking|execute[sd]?|executing|trigger(?:s|ing|ed)?"
    r"|call(?:s|ing|ed)?|use|using|delegate[sd]?|delegating)"
    r"\s*(?:the\s+|to\s+)?[`\"']?$",
    re.IGNORECASE,
)
# "call /health to check the server": one calls a route as readily as a command,
# so after that verb the weaker vocabulary of a service is enough to stay silent.
_CALL_VERB_BEFORE_RE = re.compile(r"\bcall(?:s|ing|ed)?\s*[`\"']?$", re.IGNORECASE)
_SERVICE_LINE_RE = re.compile(
    r"\b(?:api|servers?|services?|requests?|responses?|ports?|status)\b", re.IGNORECASE
)


def _defined_in_document(text: str, name: str) -> bool:
    """True when a line, list item, table row or heading of ``text`` opens with
    ``/name``: the file has a catalog entry for the term, so a later "run
    /name" refers to something the file itself describes."""
    pattern = (
        r"^[ \t]*(?:[-*+]|\d+[.)]|#{1,6}|\|)?[ \t]*(?:\*\*|__|`)*/" + re.escape(name) + r"(?![\w-])"
    )
    return re.search(pattern, text, re.MULTILINE | re.IGNORECASE) is not None


def _blank(match: re.Match[str]) -> str:
    return _NOT_NEWLINE_RE.sub(" ", match.group(0))


def _prose_only(text: str) -> str:
    """``text`` with fenced code blocks and HTML comments replaced by spaces.

    Offsets and line numbers are unchanged, so a position in the result is the
    same position in the file.
    """
    out: list[str] = []
    fence: str | None = None
    for line in text.split("\n"):
        stripped = line.lstrip()
        marker = stripped[:3]
        if fence is None and marker in ("```", "~~~"):
            fence = marker
            out.append(" " * len(line))
        elif fence is not None:
            if marker == fence:
                fence = None
            out.append(" " * len(line))
        else:
            out.append(line)
    return _HTML_COMMENT_RE.sub(_blank, "\n".join(out))


def _settings_enable_plugins(settings: Path) -> bool:
    try:
        data = json.loads(settings.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    enabled = data.get("enabledPlugins")
    if isinstance(enabled, dict):
        return any(bool(v) for v in enabled.values())
    return bool(enabled)


def _plugins_enabled(root: Path) -> bool:
    """True when the project settings at the repository root enable a plugin."""
    return any(
        _settings_enable_plugins(root / ".claude" / name)
        for name in ("settings.json", "settings.local.json")
    )


def _is_root_context_file(path: Path, root: Path) -> bool:
    """``CLAUDE.md`` or ``.claude/CLAUDE.md`` of the scanned root: the files
    every session in the project loads. A context file deeper in the tree is
    loaded on demand, and is often a template or an example for another setup.
    """
    try:
        parent = path.resolve().parent
        resolved_root = root.resolve()
    except OSError:
        return False
    return parent == resolved_root or parent == resolved_root / ".claude"


class ClaudeMdReferencesNonexistentCommand:
    meta = RuleMeta(
        id="claude-md/references-nonexistent-command",
        tier="advisory",
        effect="advice",
        scope="SETUP",
        default_severity=Severity.WARNING,
        fixable=False,
        description=(
            "Flag a slash command an always-loaded context file tells the agent to invoke"
            " when no command or skill of that name exists in the repository"
        ),
        category=RuleCategory.CONTENT,
        messages={
            "missing": (
                "'/{{name}}' on line {{line}} is written as a slash-command invocation, but"
                " no command or skill named '{{name}}' exists in this repository and it is"
                " not a known Claude Code built-in. This file is loaded into every session:"
                " unless a plugin or user-level configuration provides the command, the"
                " instruction points at nothing."
            ),
            "missing_did_you_mean": (
                "'/{{name}}' on line {{line}} is written as a slash-command invocation, but"
                " no command or skill named '{{name}}' exists in this repository and it is"
                " not a known Claude Code built-in. This file is loaded into every session:"
                " unless a plugin or user-level configuration provides the command, the"
                " instruction points at nothing. Did you mean '/{{suggestion}}'?"
            ),
        },
        target_type=ComponentType.CLAUDE_MD,
        tools=("claude",),
        default_suggestion=(
            "Create the command or skill, correct the name, or remove the instruction."
            " A command defined outside the repository is not visible to this check;"
            " reference a plugin's command as /plugin:command."
        ),
    )

    def create(self, context: RuleContext) -> None:
        cmd = context.claude_md
        if cmd is None or not cmd.raw_content:
            return
        if context.source_tool not in (None, "claude"):
            return  # the built-in list and the /name syntax checked here are Claude Code's
        root = context.artifacts.project_root
        if root is None or not root.is_dir():
            return  # a lone file: there is no setup to resolve the name against
        if not _is_root_context_file(Path(cmd.file_path), root):
            return
        if _plugins_enabled(root):
            return

        idx = component_index(context)
        # Lowercased name -> the spelling in the tree, for the "did you mean" hint.
        project_names = {n.lower(): n for n in sorted(idx["commands"] | idx["skills"])}
        known = set(project_names) | {n.lower() for n in idx["agents"]}
        # A plugin can register commands from code; they carry the plugin's name.
        own_plugins = tuple(sorted(p.lower() for p in idx["plugins"]))
        # With no command or skill in the tree at all, a name is more likely to
        # come from outside the repository than to be missing from it.
        severity = None if project_names else Severity.INFO

        text = _prose_only(cmd.raw_content)
        seen: set[str] = set()
        for name, offset in iter_slash_invocations(text, verb_only=True):
            lowered = name.lower()
            if lowered in seen:
                continue
            if lowered in known or lowered in _BUILTINS or lowered in _FS_ROOTS:
                continue
            if name.isdigit() or lowered.startswith("mcp__") or name[-1] in "-_":
                continue  # `/fk-*`: a family of commands, not one name
            if any(lowered == p or lowered.startswith(p + "-") for p in own_plugins):
                continue
            if not _COMMAND_VERB_BEFORE_RE.search(text[max(0, offset - 40) : offset]):
                continue
            end = offset + 1 + len(name)
            rest = text[end : end + 40]
            if rest[:1] in ("?", "=", "&", "#", "@", "%", "\\", "*", "<", "{"):
                continue  # a URL, a path fragment, a glob or a placeholder
            if rest[:1] == ":" and rest[1:2].strip():
                continue  # /plugin:command (or the bare `/plugin:` prefix): not in the tree
            if rest[:1] == "." and rest[1:2].isalnum():
                continue  # a dotted name
            if _LOCATION_NOUN_AFTER_RE.match(rest):
                continue
            line_start = text.rfind("\n", 0, offset) + 1
            line_end = text.find("\n", offset)
            line_text = text[line_start : line_end if line_end >= 0 else len(text)]
            if line_text.lstrip().startswith(">"):
                continue  # a quoted note or callout, not one of the file's own instructions
            if _HTTP_LINE_RE.search(line_text):
                continue
            if _CALL_VERB_BEFORE_RE.search(text[max(0, offset - 12) : offset]) and (
                _SERVICE_LINE_RE.search(line_text)
            ):
                continue
            if _defined_in_document(text, name):
                continue
            entry = safe_join(root, name)
            if entry is not None and entry.exists():
                continue  # `/docs`: a path from the repository root
            seen.add(lowered)

            line = text.count("\n", 0, offset) + 1
            close = difflib.get_close_matches(lowered, sorted(project_names), n=1, cutoff=0.75)
            data: dict[str, str | int] = {"name": name, "line": line}
            if close:
                data["suggestion"] = project_names[close[0]]
            context.report(
                ReportDescriptor(
                    message_id="missing_did_you_mean" if close else "missing",
                    data=data,
                    location=Location(file=cmd.file_path, start_line=line),
                    severity_override=severity,
                )
            )
