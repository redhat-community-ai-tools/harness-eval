"""Flag permissions.allow entries that a permissions.ask entry also matches.

Claude Code evaluates permission rules in the order deny, ask, allow, and the
first match decides; rule specificity does not change the order. An allow
entry that an ask entry also matches (the same entry, a bare tool name, or a
broader pattern) therefore never auto-approves anything: the user is prompted
every time. The condition is decidable from the settings file alone.

Containment follows the documented matching and is reported only where it can
be shown: ``Bash(rm:*)`` covers ``Bash(rm -rf build)`` but not
``Bash(rmdir:*)``, because the trailing wildcard requires a space.

An allow entry that a deny entry also covers is left to
``hooks/permission-contradiction``; deny is evaluated first, so that is the
finding that describes what happens.
"""

from __future__ import annotations

import json
import re

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules.hooks._permissions import entry_covers, permission_lists
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)

_ALLOW_LIST_RE = re.compile(r'"permissions"\s*:.*?"allow"\s*:\s*\[', re.S)


def _allow_entry_line(raw: str, entry: str) -> int | None:
    """Line of ``entry`` inside the ``permissions.allow`` array, when it can be
    found by text search (the same string may also sit in the ask list)."""
    m = _ALLOW_LIST_RE.search(raw)
    if m is None:
        return None
    pos = raw.find(json.dumps(entry), m.end())
    if pos < 0:
        return None
    return raw.count("\n", 0, pos) + 1


class HooksPermissionAskShadowed:
    meta = RuleMeta(
        id="hooks/permission-ask-shadowed",
        tier="provisional",
        effect="block",
        default_severity=Severity.WARNING,
        fixable=False,
        description=(
            "Flag permissions.allow entries that a permissions.ask entry also matches,"
            " because ask is evaluated before allow and the allow never auto-approves"
        ),
        category=RuleCategory.CROSS_COMPONENT,
        messages={
            "shadowed": (
                "permissions.allow entry '{{allow}}' is also matched by permissions.ask"
                " entry '{{ask}}'. Claude Code evaluates deny, then ask, then allow, and the"
                " first match decides: the ask rule takes precedence, so this allow entry"
                " never auto-approves."
            ),
        },
        target_type=ComponentType.HOOKS,
        tools=("claude",),
        default_suggestion=(
            "Remove the allow entry, or remove or narrow the ask entry so the two do not overlap."
        ),
    )

    def create(self, context: RuleContext) -> None:
        hooks_data = context.hooks
        if hooks_data is None:
            return
        if context.source_tool is not None and context.source_tool != "claude":
            return
        lists = permission_lists(hooks_data.raw_content)
        if lists is None:
            return
        allow, ask = lists["allow"], lists["ask"]
        if not allow or not ask:
            return  # absent, empty, or not a JSON array
        deny = lists["deny"] or []

        raw = hooks_data.raw_content
        reported: set[str] = set()
        for a in allow:
            if a in reported:
                continue
            if any(entry_covers(d, a, strict=True) for d in deny):
                continue  # deny wins before ask is consulted: permission-contradiction reports it
            for k in ask:
                if entry_covers(k, a, strict=True):
                    reported.add(a)
                    context.report(
                        ReportDescriptor(
                            message_id="shadowed",
                            data={"allow": a, "ask": k},
                            location=Location(
                                file=hooks_data.file_path, start_line=_allow_entry_line(raw, a)
                            ),
                        )
                    )
                    break
