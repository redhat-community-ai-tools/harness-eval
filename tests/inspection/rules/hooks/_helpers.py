"""Shared helpers for hooks rule tests."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.parsers import parse_hooks
from harness_eval.inspection.registry import _registry
from harness_eval.inspection.rules import register_all_rules
from harness_eval.inspection.types import (
    ReportDescriptor,
    RuleContext,
    Severity,
)


def _make_hook_settings(tmp_path: Path, event: str, command: str) -> str:
    settings = {"hooks": {event: [{"command": command}]}}
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(json.dumps(settings))
    return str(settings_path)


def _settings(tmp_path: Path, data: dict) -> str:
    d = tmp_path / ".claude"
    d.mkdir(parents=True, exist_ok=True)
    p = d / "settings.json"
    p.write_text(json.dumps(data))
    return str(p)


def _ensure_rules() -> None:
    if not _registry:
        register_all_rules()


def _make_hooks_context(
    tmp_path: Path, settings_data: dict, **kwargs: object
) -> tuple[RuleContext, list[ReportDescriptor]]:
    settings_file = tmp_path / "settings.json"
    settings_file.write_text(json.dumps(settings_data))
    hooks = parse_hooks(str(settings_file))
    reports: list[ReportDescriptor] = []
    from harness_eval.inspection.parsers import parse_skill

    dummy_skill = parse_skill(str(tmp_path))
    ctx = RuleContext(
        skill=dummy_skill,
        report=reports.append,
        severity=Severity.ERROR,
        target=hooks,
    )
    return ctx, reports
