"""The GitHub Action's ``mode: essential`` runs only the fact-based steps."""

from __future__ import annotations

from pathlib import Path

import yaml

ACTION = (
    Path(__file__).resolve().parent.parent / ".github" / "actions" / "harness-eval" / "action.yml"
)
SKIPPED_IN_ESSENTIAL = ("Security gate", "Lint gate", "Generate SARIF", "Upload SARIF")
KEPT_IN_ESSENTIAL = ("Autonomy check", "Gate")


def _action() -> dict:
    return yaml.safe_load(ACTION.read_text(encoding="utf-8"))


def _steps() -> dict[str, dict]:
    return {step["name"]: step for step in _action()["runs"]["steps"]}


def test_mode_defaults_to_full() -> None:
    assert _action()["inputs"]["mode"]["default"] == "full"


def test_essential_skips_the_heuristic_and_advice_steps() -> None:
    steps = _steps()
    for name in SKIPPED_IN_ESSENTIAL:
        assert "inputs.mode != 'essential'" in steps[name]["if"], name


def test_essential_keeps_the_fact_based_steps() -> None:
    steps = _steps()
    for name in KEPT_IN_ESSENTIAL:
        assert "inputs.mode" not in steps[name]["if"], name


def test_skipped_steps_count_as_passed_in_the_outputs() -> None:
    outputs = _action()["outputs"]
    for name in ("security-passed", "lint-passed"):
        assert "inputs.mode == 'essential'" in outputs[name]["value"], name


def test_an_unknown_mode_is_rejected() -> None:
    install = _steps()["Install harness-eval"]["run"]
    assert "full|essential) ;;" in install
    assert "exit 1" in install
