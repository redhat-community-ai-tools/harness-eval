"""Flag a permission entry that cannot match any tool call.

A permission rule is ``Tool`` or ``Tool(specifier)`` and the tool name is
compared exactly. Two shapes are therefore dead on arrival, and both are
decidable from the settings file alone:

- the tool name is a known tool spelt in another letter case (``bash(rm:*)``,
  ``webfetch``). No tool has that name.
- the entry opens a parenthesis and does not end with one (``Bash(rm -rf``).

In ``permissions.deny`` or ``permissions.ask`` the entry reads like a
restriction and restricts nothing; in ``permissions.allow`` it approves
nothing. A name that matches no known tool in any letter case is left alone:
it may be a tool newer than the list this rule ships with.
"""

from __future__ import annotations

import json

from harness_eval.core.types import ComponentType
from harness_eval.data import load_tool_names
from harness_eval.inspection.rules.hooks._permissions import permission_lists
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)

_CONSEQUENCE = {
    "deny": "blocks nothing",
    "ask": "never prompts",
    "allow": "approves nothing",
}


def _entry_line(raw: str, entry: str) -> int | None:
    pos = raw.find(json.dumps(entry))
    return raw.count("\n", 0, pos) + 1 if pos >= 0 else None


class HooksPermissionEntryUnmatchable:
    meta = RuleMeta(
        id="hooks/permission-entry-unmatchable",
        tier="provisional",
        effect="block",
        default_severity=Severity.ERROR,
        fixable=False,
        description=(
            "Flag a permissions.deny, ask or allow entry that can match no tool call: a"
            " known tool name in the wrong letter case, or an unclosed parenthesis"
        ),
        category=RuleCategory.STRUCTURAL,
        messages={
            "case": (
                "permissions.{{list}} entry '{{entry}}' matches no tool: tool names are"
                " case-sensitive and the tool is '{{expected}}', not '{{tool}}'. As"
                " written the entry {{consequence}}."
            ),
            "unclosed": (
                "permissions.{{list}} entry '{{entry}}' opens a parenthesis and does not"
                " end with one, so it is not a valid rule. As written the entry"
                " {{consequence}}."
            ),
        },
        target_type=ComponentType.HOOKS,
        tools=("claude",),
        default_suggestion=(
            "Write the entry as Tool or Tool(specifier), with the tool name spelt"
            " exactly as the client spells it."
        ),
    )

    def create(self, context: RuleContext) -> None:
        hooks_data = context.hooks
        if hooks_data is None:
            return
        if context.source_tool is not None and context.source_tool != "claude":
            return
        raw = hooks_data.raw_content
        lists = permission_lists(raw)
        if lists is None:
            return
        tools = load_tool_names()
        by_folded = {name.casefold(): name for name in tools}
        known = set(tools)
        for list_name in ("deny", "ask", "allow"):
            seen: set[str] = set()
            for entry in lists[list_name] or []:
                text = entry.strip()
                if not text or text in seen:
                    continue
                seen.add(text)
                tool = text.split("(", 1)[0].strip()
                if tool.startswith("mcp__"):
                    continue  # MCP tool names are not known statically
                data: dict[str, str | int] = {
                    "list": list_name,
                    "entry": text,
                    "consequence": _CONSEQUENCE[list_name],
                }
                message_id = None
                if "(" in text and not text.endswith(")"):
                    message_id = "unclosed"
                elif tool not in known and tool.casefold() in by_folded:
                    message_id = "case"
                    data.update(tool=tool, expected=by_folded[tool.casefold()])
                if message_id is None:
                    continue
                context.report(
                    ReportDescriptor(
                        message_id=message_id,
                        data=data,
                        location=Location(
                            file=hooks_data.file_path, start_line=_entry_line(raw, entry)
                        ),
                    )
                )
