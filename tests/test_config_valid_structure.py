"""Tests for config/valid-structure rule — Gemini, Codex, and Copilot validators.

The OpenCode path is covered in test_modern_config_rules.py.  These tests
fill in coverage for the other source_tool validators.
"""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_config

RULE_ID = "config/valid-structure"
RULE_CONFIG = {RULE_ID: "error"}


def _config(tmp_path: Path, content: str, name: str = "settings.json") -> str:
    path = tmp_path / name
    path.write_text(content)
    return str(path)


def _ids(result) -> list[str]:
    return [f.rule_id for f in result.diagnostics]


def _messages(result) -> list[str]:
    return [f.message for f in result.diagnostics]


# --- Parse errors ---


class TestParseFallback:
    def test_unparseable_config(self, tmp_path: Path) -> None:
        """Non-JSON/TOML content is flagged as a parse error."""
        path = _config(tmp_path, "not valid json or toml {{", "bad.json")
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)
        assert any("JSON" in m or "object" in m for m in _messages(result))


# --- Gemini ---


class TestGeminiValidStructure:
    def test_valid_gemini_config(self, tmp_path: Path) -> None:
        path = _config(
            tmp_path,
            json.dumps(
                {
                    "mcp": {"allowed": ["tool-a"]},
                    "skills": {"enabled": True},
                    "hooksConfig": {"enabled": True},
                    "security": {},
                }
            ),
        )
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert _ids(result) == []

    def test_mcp_must_be_object(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"mcp": "not-an-object"}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)
        assert any("mcp" in m and "object" in m for m in _messages(result))

    def test_mcp_allowed_must_be_string_list(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"mcp": {"allowed": [1, 2]}}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_mcp_excluded_must_be_string_list(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"mcp": {"excluded": [True]}}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_skills_must_be_object(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"skills": "nope"}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_skills_enabled_must_be_bool(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"skills": {"enabled": "yes"}}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_skills_disabled_must_be_string_list(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"skills": {"disabled": [42]}}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_hooks_config_must_be_object(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"hooksConfig": []}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_hooks_config_enabled_must_be_bool(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"hooksConfig": {"enabled": "yes"}}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_hooks_config_disabled_must_be_string_list(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"hooksConfig": {"disabled": [1]}}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)

    def test_security_must_be_object(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"security": "high"}))
        result = lint_config(path, RULE_CONFIG, source_tool="gemini")
        assert RULE_ID in _ids(result)


# --- Codex ---


class TestCodexValidStructure:
    def test_valid_codex_config(self, tmp_path: Path) -> None:
        path = _config(
            tmp_path,
            'approval_policy = "on-request"\nsandbox_mode = "restricted"\n',
            "config.toml",
        )
        result = lint_config(path, RULE_CONFIG, source_tool="codex")
        assert _ids(result) == []

    def test_approval_policy_must_be_string(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"approval_policy": 42}))
        result = lint_config(path, RULE_CONFIG, source_tool="codex")
        assert RULE_ID in _ids(result)

    def test_sandbox_mode_must_be_string(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"sandbox_mode": True}))
        result = lint_config(path, RULE_CONFIG, source_tool="codex")
        assert RULE_ID in _ids(result)

    def test_mcp_servers_must_be_object(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"mcp_servers": ["not", "object"]}))
        result = lint_config(path, RULE_CONFIG, source_tool="codex")
        assert RULE_ID in _ids(result)


# --- Copilot ---


class TestCopilotValidStructure:
    def test_valid_copilot_config(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"hooks": {"pre-commit": "lint"}}))
        result = lint_config(path, RULE_CONFIG, source_tool="copilot")
        assert _ids(result) == []

    def test_hooks_must_be_object(self, tmp_path: Path) -> None:
        path = _config(tmp_path, json.dumps({"hooks": "not-object"}))
        result = lint_config(path, RULE_CONFIG, source_tool="copilot")
        assert RULE_ID in _ids(result)

    def test_no_hooks_key_is_clean(self, tmp_path: Path) -> None:
        """A Copilot config without hooks is valid."""
        path = _config(tmp_path, json.dumps({"other": "stuff"}))
        result = lint_config(path, RULE_CONFIG, source_tool="copilot")
        diags = [d for d in result.diagnostics if d.rule_id == RULE_ID]
        assert len(diags) == 0
