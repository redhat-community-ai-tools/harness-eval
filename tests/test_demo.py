"""The demo examples must keep producing the results the demo README promises."""

from pathlib import Path

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli

DEMO = Path(__file__).resolve().parent.parent / "demo"

# (example, command, extra flag) -> text the terminal report must contain
EXPECTED = [
    ("skills/commit-message", "harness-lint", None, "Summary: no issues found"),
    ("skills/commit-message", "harness-security", None, "Risk Assessment: SAFE"),
    ("skills/quick-setup", "harness-lint", None, "Summary: 1 error, 1 warning"),
    ("skills/quick-setup", "harness-security", None, "Errors: 4 | Warnings: 0"),
    ("setups/01-clean", "harness-lint", None, "Summary: no issues found"),
    ("setups/01-clean", "harness-lint", "--all", "Summary: no issues found"),
    ("setups/01-clean", "harness-security", None, "Risk Assessment: SAFE"),
    ("setups/02-silent-typos", "harness-lint", "--all", "Summary: 3 errors, 2 warnings"),
    ("setups/03-messy-skills", "harness-lint", None, "Summary: 1 error, 5 warnings"),
    ("setups/04-leaky-skill", "harness-security", None, "Errors: 2 | Warnings: 0"),
    ("setups/05-risky-settings", "harness-security", None, "Errors: 1 | Warnings: 3"),
    ("setups/06-hidden-instructions", "harness-security", None, "Errors: 2 | Warnings: 0"),
    ("setups/07-huge-skill", "harness-lint", None, "Summary: 2 warnings"),
    ("setups/08-circular-skills", "harness-lint", None, "Summary: 1 warning"),
    ("setups/09-missing-files", "harness-lint", "--all", "Summary: 3 errors"),
    ("setups/10-risky-mcp", "harness-security", None, "Risk Assessment: CAUTION"),
]

# A single skill folder inside a setup, scanned on its own.
SINGLE_SKILL = [
    ("setups/07-huge-skill/.claude/skills/api-guide", "harness-lint", None, "Summary: 2 warnings"),
    (
        "setups/07-huge-skill/.claude/skills/api-guide",
        "harness-security",
        None,
        "Risk Assessment: SAFE",
    ),
]


def test_every_example_is_covered() -> None:
    on_disk = {
        f"{group}/{p.name}"
        for group in ("skills", "setups")
        for p in (DEMO / group).iterdir()
        if p.is_dir()
    }
    assert on_disk == {example for example, _, _, _ in EXPECTED}


@pytest.mark.parametrize(("example", "command", "flag", "expected"), EXPECTED + SINGLE_SKILL)
def test_demo_result(example: str, command: str, flag: str | None, expected: str) -> None:
    args = [command, str(DEMO / example)]
    if flag:
        args.append(flag)
    result = CliRunner().invoke(cli, args)
    assert expected in result.output
