"""The demo examples must keep producing the results the demo README promises."""

import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli

DEMO = Path(__file__).resolve().parent.parent / "demo"
# The attack examples ship zipped so AI review bots that scan this repo do not
# block on them (demo/README.md explains this to the audience).
ATTACK_ZIP = DEMO / "attack-examples.zip"


def _zipped_examples() -> set[str]:
    with zipfile.ZipFile(ATTACK_ZIP) as zf:
        return {"/".join(name.split("/")[:2]) for name in zf.namelist()}


@pytest.fixture(scope="module")
def extracted(tmp_path_factory: pytest.TempPathFactory) -> Path:
    dest = tmp_path_factory.mktemp("attack-examples")
    with zipfile.ZipFile(ATTACK_ZIP) as zf:
        zf.extractall(dest)
    return dest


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
    assert on_disk | _zipped_examples() == {example for example, _, _, _ in EXPECTED}


def test_attack_examples_are_only_in_the_zip() -> None:
    # The extracted copies are gitignored; the committed tree must not hold them.
    assert _zipped_examples() == {"skills/quick-setup", "setups/06-hidden-instructions"}


@pytest.mark.parametrize(("example", "command", "flag", "expected"), EXPECTED + SINGLE_SKILL)
def test_demo_result(
    example: str, command: str, flag: str | None, expected: str, extracted: Path
) -> None:
    root = extracted if example in _zipped_examples() else DEMO
    args = [command, str(root / example)]
    if flag:
        args.append(flag)
    result = CliRunner().invoke(cli, args)
    assert expected in result.output
