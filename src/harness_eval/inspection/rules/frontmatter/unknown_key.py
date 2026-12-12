"""Flag a skill frontmatter key the client does not read.

Claude Code ignores a frontmatter field it does not recognize, without an
error: ``tools: Bash`` in a skill pre-approves nothing (the key is
``allowed-tools``) and ``licence: MIT`` declares no license. A key that
resembles one the client reads is reported as a probable misspelling; the
other unknown keys of a skill are reported together, once, at info, since
custom data is legitimate but belongs under ``metadata``, the one map the
Agent Skills spec leaves free-form.

A key that differs from a known one only by case or separator is left to
``frontmatter/near-miss-key``, so each defect is reported once. Keys nested
under ``metadata`` are never looked at. The rule is silent when the client is
unknown or its vocabulary is not recorded (see ``_keys.known_keys_for``).
"""

from __future__ import annotations

import difflib

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules.frontmatter._keys import known_keys_for, normalize_key
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)

# Keys borrowed from another component type or another spelling tradition that
# difflib does not rate as close. Used only when the target is a known key.
_ALIASES: dict[str, str] = {
    "tools": "allowed-tools",
    "licence": "license",
    "desc": "description",
}

_CLOSE_MATCH_CUTOFF = 0.85


def _intended_key(key: str, known: frozenset[str]) -> str | None:
    lowered = key.lower()
    alias = _ALIASES.get(lowered)
    if alias in known:
        return alias
    close = difflib.get_close_matches(lowered, sorted(known), n=1, cutoff=_CLOSE_MATCH_CUTOFF)
    return close[0] if close else None


class FrontmatterUnknownKey:
    meta = RuleMeta(
        id="frontmatter/unknown-key",
        tier="advisory",
        effect="advice",
        default_severity=Severity.WARNING,
        fixable=False,
        description=(
            "Flag a top-level skill frontmatter key that the client does not read and the"
            " Agent Skills spec does not define; the client ignores it silently"
        ),
        category=RuleCategory.FRONTMATTER,
        messages={
            "misspelt": (
                "Frontmatter key '{{key}}' is not a key Claude Code reads in a skill; it is"
                " ignored without an error. Did you mean '{{expected}}'?"
            ),
            "unknown": (
                "Frontmatter key {{keys}} is not a key Claude Code reads in a skill and is"
                " not in the Agent Skills spec; it is ignored without an error. Custom data"
                " belongs under 'metadata'."
            ),
            "unknown_many": (
                "Frontmatter keys {{keys}} are not keys Claude Code reads in a skill and are"
                " not in the Agent Skills spec; they are ignored without an error. Custom data"
                " belongs under 'metadata'."
            ),
        },
        target_type=ComponentType.SKILL,
        tools=("claude",),
        default_suggestion=(
            "Rename the key to the one the client documents, or move custom data under 'metadata'."
        ),
    )

    def create(self, context: RuleContext) -> None:
        skill = context.skill
        if skill is None:
            return
        known = known_keys_for(context.source_tool, ComponentType.SKILL)
        if known is None:
            return
        frontmatter = skill.frontmatter
        if not isinstance(frontmatter, dict) or not frontmatter:
            return
        near_miss = {normalize_key(k) for k in known}
        content_lines = skill.raw_content.split("\n")
        default_line = skill.frontmatter_start_line or 1

        def line_of(key: str) -> int:
            for i, content_line in enumerate(content_lines, 1):
                if content_line.startswith(key + ":"):
                    return i
            return default_line

        unrelated: list[str] = []
        for key in frontmatter:
            if not isinstance(key, str) or not key or key in known:
                continue
            if normalize_key(key) in near_miss:
                continue  # a case or separator variant: frontmatter/near-miss-key reports it
            expected = _intended_key(key, known)
            if expected is None:
                unrelated.append(key)
                continue
            context.report(
                ReportDescriptor(
                    message_id="misspelt",
                    data={"key": key, "expected": expected},
                    location=Location(file=skill.skill_md_path, start_line=line_of(key)),
                )
            )
        if unrelated:
            # One observation per skill: a setup that keeps its own fields in
            # every skill gets one line each, not one per field.
            context.report(
                ReportDescriptor(
                    message_id="unknown" if len(unrelated) == 1 else "unknown_many",
                    data={"keys": ", ".join(f"'{k}'" for k in unrelated), "count": len(unrelated)},
                    location=Location(file=skill.skill_md_path, start_line=line_of(unrelated[0])),
                    severity_override=Severity.INFO,
                )
            )
