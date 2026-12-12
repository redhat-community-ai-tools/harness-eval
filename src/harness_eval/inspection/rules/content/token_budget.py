from __future__ import annotations

import contextlib
from collections.abc import Mapping
from typing import Any

from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)
from harness_eval.utils.tokens import count_tokens, is_fallback

DEFAULT_CONTEXT_BUDGET = 25000
DEFAULT_CONCURRENT_SKILLS = 5
ABSOLUTE_CEILING = 5000
MAX_LINES = 500


def _read_options(options: list[Any]) -> tuple[int, int | None]:
    """Return ``(concurrent skills, budget set for the scan or None)``.

    Two option forms are accepted after the severity:
      - a number: the concurrent-skill count the default budget is divided by;
      - a mapping with ``budget`` (a per-skill body-token limit that replaces
        the computed one, e.g. from ``harness-lint --skill-token-budget``)
        and/or ``concurrent``.
    Values that are not positive integers are ignored.
    """
    concurrent = DEFAULT_CONCURRENT_SKILLS
    budget: int | None = None
    for index, option in enumerate(options):
        if isinstance(option, Mapping):
            with contextlib.suppress(ValueError, TypeError):
                if "concurrent" in option:
                    concurrent = int(option["concurrent"])
            with contextlib.suppress(ValueError, TypeError):
                if "budget" in option and int(option["budget"]) > 0:
                    budget = int(option["budget"])
        elif index == 0:
            with contextlib.suppress(ValueError, TypeError):
                concurrent = int(option)
    return max(concurrent, 1), budget


class TokenBudget:
    meta: RuleMeta = RuleMeta(
        id="content/token-budget",
        effect="advice",
        default_severity=Severity.WARNING,
        fixable=False,
        description="Skill body should be within adaptive token budget and under 500 lines",
        category=RuleCategory.CONTENT,
        messages={
            "over_budget": "Skill body is {{tokens}} tokens — computed budget is {{budget}} ({{context_budget}} / {{concurrent}} concurrent, ceiling {{ceiling}})",
            "over_set_budget": "Skill body is {{tokens}} tokens — the budget set for this scan is {{budget}}",
            "over_lines": "SKILL.md is {{lines}} lines — Anthropic recommends keeping SKILL.md under 500 lines",
        },
        default_suggestion="Split the skill into smaller focused skills, or trim low-value content.",
    )

    def create(self, context: RuleContext) -> None:
        skill = context.skill
        if skill is None:
            return
        if not skill.raw_content:
            return

        concurrent, set_budget = _read_options(context.options)
        budget = set_budget or min(DEFAULT_CONTEXT_BUDGET // concurrent, ABSOLUTE_CEILING)

        body_tokens = count_tokens(skill.body) if skill.body else 0

        if body_tokens > budget:
            token_str = f"~{body_tokens}" if is_fallback() else str(body_tokens)
            location = Location(file=skill.skill_md_path, start_line=skill.body_start_line or 1)
            if set_budget:
                context.report(
                    ReportDescriptor(
                        message_id="over_set_budget",
                        data={"tokens": token_str, "budget": str(budget)},
                        location=location,
                    )
                )
            else:
                context.report(
                    ReportDescriptor(
                        message_id="over_budget",
                        data={
                            "tokens": token_str,
                            "budget": str(budget),
                            "context_budget": str(DEFAULT_CONTEXT_BUDGET),
                            "concurrent": str(concurrent),
                            "ceiling": str(ABSOLUTE_CEILING),
                        },
                        location=location,
                    )
                )

        line_count = len(skill.raw_content.split("\n"))
        if line_count > MAX_LINES:
            context.report(
                ReportDescriptor(
                    message_id="over_lines",
                    data={"lines": str(line_count)},
                    location=Location(
                        file=skill.skill_md_path,
                        start_line=1,
                    ),
                )
            )
