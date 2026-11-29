"""The demo setups must keep producing the exit codes the demo README promises."""

from pathlib import Path

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli

SETUPS = Path(__file__).resolve().parent.parent / "demo" / "setups"

# setup -> (harness-autonomy, harness-security --fail-on-error, harness-lint --fail-on-error)
EXPECTED = {
    "01-clean": (0, 0, 0),
    "02-silent-typos": (1, 0, 0),
    "03-leaky-skill": (1, 1, 0),
    "04-trust-decisions": (2, 1, 0),
    "05-hidden-instructions": (0, 1, 0),
    "06-messy-but-harmless": (0, 0, 1),
}


def test_every_setup_is_covered() -> None:
    assert sorted(p.name for p in SETUPS.iterdir() if p.is_dir()) == sorted(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_demo_exit_codes(name: str) -> None:
    target = str(SETUPS / name)
    runner = CliRunner()
    codes = (
        runner.invoke(cli, ["harness-autonomy", target]).exit_code,
        runner.invoke(cli, ["harness-security", target, "--fail-on-error"]).exit_code,
        runner.invoke(cli, ["harness-lint", target, "--fail-on-error"]).exit_code,
    )
    assert codes == EXPECTED[name]
