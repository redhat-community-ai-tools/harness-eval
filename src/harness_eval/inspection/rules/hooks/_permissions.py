"""Permission-entry matching shared by the settings rules that compare the
``permissions.allow``, ``permissions.ask`` and ``permissions.deny`` lists."""

from __future__ import annotations

import fnmatch
import json
import re

_ENTRY_RE = re.compile(r"^(?P<tool>[A-Za-z_][\w]*)(?:\((?P<spec>.*)\))?$")


def parse_entry(entry: str) -> tuple[str, str | None] | None:
    m = _ENTRY_RE.match(entry.strip())
    if not m:
        return None
    return m.group("tool"), m.group("spec")


def _spec_to_glob(spec: str) -> str:
    """Turn a Claude Code permission spec into an fnmatch glob.

    ``npm:*`` and ``npm *`` both mean "npm followed by anything". A trailing
    ``*`` with no separator is treated the same way.
    """
    spec = spec.strip()
    if spec.endswith(":*"):
        return spec[:-2] + "*"
    return spec


def _trailing_wildcard_prefix(spec: str) -> str | None:
    """``npm run`` for ``npm run *``: the prefix of a spec whose only wildcard
    is a trailing one that follows a space. None for any other shape."""
    if spec.endswith(" *") and "*" not in spec[:-2]:
        return spec[:-2]
    return None


def _bash_spec_covers(covering: str, covered: str) -> bool:
    """Containment of two ``Bash(...)`` specs under the documented matching:

    - ``npm run *`` (also written ``npm run:*``) matches ``npm run`` alone and
      ``npm run`` followed by a space and anything. The space is part of the
      rule, so ``ls *`` does not match ``lsof``.
    - ``ls*`` has no space and is a plain prefix match.
    - A ``*`` elsewhere stands in for any text; a spec without ``*`` matches
      one exact command.

    Answers True only when every command the covered spec can match is matched
    by the covering one; where that cannot be shown, the answer is False.
    """
    c = covering[:-2] + " *" if covering.endswith(":*") else covering
    a = covered[:-2] + " *" if covered.endswith(":*") else covered
    if c == a or c == "*":
        return True
    a_prefix = _trailing_wildcard_prefix(a)
    # What every command matched by the covered spec starts with.
    a_literal = a_prefix if a_prefix is not None else a.split("*", 1)[0]
    c_prefix = _trailing_wildcard_prefix(c)
    if c_prefix is not None:
        if a_prefix is not None or "*" not in a:
            return a_literal == c_prefix or a_literal.startswith(c_prefix + " ")
        return a_literal.startswith(c_prefix + " ")
    if c.endswith("*") and "*" not in c[:-1]:
        return a_literal.startswith(c[:-1])
    if "*" in c and "*" not in a:
        pattern = ".*".join(re.escape(part) for part in c.split("*"))
        return re.fullmatch(pattern, a, re.S) is not None
    return False


def _path_spec_covers(covering: str, covered: str) -> bool:
    """Containment of two specs of a tool other than Bash: the same spec, or a
    directory subtree (``src/**``) over a path or subtree below it."""
    if covering == covered:
        return True
    if covering.endswith("/**") and "*" not in covering[:-3]:
        literal = covered.split("*", 1)[0]
        return literal.startswith(covering[:-2])
    return False


def entry_covers(covering: str, covered: str, *, strict: bool = False) -> bool:
    """Return True when ``covering`` matches every tool call ``covered`` matches.

    Three cases: the two entries are identical, ``covering`` is a bare tool
    name (``Bash``) and ``covered`` a scoped entry of the same tool, or the
    spec of ``covering`` is a pattern that contains the spec of ``covered``.

    The third case is decided with ``fnmatch`` by default, which reads
    ``Bash(rm:*)`` as the prefix ``rm*`` and so also places ``Bash(rmdir:*)``
    inside it. With ``strict`` it follows the documented matching instead (see
    :func:`_bash_spec_covers`) and answers False whenever containment cannot be
    shown; a rule whose finding must be a fact uses that mode.
    """
    d = parse_entry(covering)
    a = parse_entry(covered)
    if d is None or a is None:
        return False
    d_tool, d_spec = d
    a_tool, a_spec = a
    if d_tool != a_tool:
        return False
    if d_spec is None:
        return True  # a bare tool entry covers every invocation of that tool
    if a_spec is None:
        return False  # a bare entry is wider than any scoped one
    if d_spec == a_spec:
        return True
    if strict:
        if d_tool == "Bash":
            return _bash_spec_covers(d_spec.strip(), a_spec.strip())
        return _path_spec_covers(d_spec.strip(), a_spec.strip())
    d_glob = _spec_to_glob(d_spec)
    a_glob = _spec_to_glob(a_spec)
    if d_glob == "*":
        return True
    # The covered spec, with its own wildcard treated as a literal, must fall inside the
    # covering glob.
    return fnmatch.fnmatchcase(a_glob.rstrip("*"), d_glob) or fnmatch.fnmatchcase(a_glob, d_glob)


def permission_lists(raw: str | None) -> dict[str, list[str] | None] | None:
    """The string entries of ``permissions.allow``, ``ask`` and ``deny`` in a
    settings file.

    Returns None when the file is not a JSON object holding a ``permissions``
    object. A list that is absent is empty; one that is present but not a JSON
    array maps to None, so a caller can stay silent about a malformed list it
    depends on without being affected by one it does not read.
    """
    if not raw or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    permissions = data.get("permissions", {})
    if not isinstance(permissions, dict):
        return None
    out: dict[str, list[str] | None] = {}
    for key in ("allow", "ask", "deny"):
        value = permissions.get(key, [])
        out[key] = [e for e in value if isinstance(e, str)] if isinstance(value, list) else None
    return out
