"""Test that documented rule counts match the actual rule registry."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import harness_eval.inspection  # noqa: F401 — triggers register_all_rules
from harness_eval.inspection.registry import get_all_rules

ROOT = Path(__file__).resolve().parent.parent


def _load_gen_module():
    spec = importlib.util.spec_from_file_location(
        "gen_rules_reference", ROOT / "scripts" / "gen_rules_reference.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOTAL_RULES_PATTERN = re.compile(r"(\d+)\s+(?:deterministic\s+)?(?:lint\s+)?rules")
SECURITY_RULES_PATTERN = re.compile(r"(\d+)\s+security\s+rules")

FILES_WITH_TOTAL_COUNT = [
    "README.md",
    "CLAUDE.md",
    "commands/harness-lint.md",
    ".cursor/commands/harness-lint.md",
    "skills/lint/SKILL.md",
    "skills/review/report-format.md",
    "docs/INSTALL.md",
    "docs/rules-reference.md",
    ".github/actions/harness-eval/action.yml",
    ".claude-plugin/marketplace.json",
]

FILES_WITH_SECURITY_COUNT = [
    ".github/actions/harness-eval/action.yml",
    "docs/INSTALL.md",
]


def _get_rule_counts() -> tuple[int, int]:
    all_rules = get_all_rules()
    total = len(all_rules)
    security = sum(1 for r in all_rules if r.meta.id.startswith("security/"))
    return total, security


class TestRuleCountDrift:
    def test_total_rule_counts_match_registry(self) -> None:
        total, security = _get_rule_counts()
        for rel_path in FILES_WITH_TOTAL_COUNT:
            path = ROOT / rel_path
            if not path.exists():
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if SECURITY_RULES_PATTERN.search(line):
                    continue
                for match in TOTAL_RULES_PATTERN.finditer(line):
                    documented = int(match.group(1))
                    if documented == security:
                        continue
                    assert documented == total, (
                        f"{rel_path}:{lineno} says {documented} rules but registry has {total}. "
                        f"Update the documented count to match."
                    )

    def test_security_rule_counts_match_registry(self) -> None:
        _, security = _get_rule_counts()
        for rel_path in FILES_WITH_SECURITY_COUNT:
            path = ROOT / rel_path
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8")
            for match in SECURITY_RULES_PATTERN.finditer(text):
                documented = int(match.group(1))
                assert documented == security, (
                    f"{rel_path} says {documented} security rules but registry has {security}. "
                    f"Update the documented count to match."
                )


class TestReadmeBadge:
    def test_badge_rule_count_matches_registry(self) -> None:
        total, _ = _get_rule_counts()
        readme = ROOT / "README.md"
        badge_pattern = re.compile(r"rules-(\d+)-blue")
        for line in readme.read_text(encoding="utf-8").splitlines():
            m = badge_pattern.search(line)
            if m:
                assert int(m.group(1)) == total, (
                    f"README.md badge says {m.group(1)} rules but registry has {total}."
                )
                return
        raise AssertionError("No rules badge found in README.md")


class TestRulesReferenceCompleteness:
    def test_every_rule_is_documented(self) -> None:
        rules_ref = ROOT / "docs" / "rules-reference.md"
        if not rules_ref.exists():
            return
        content = rules_ref.read_text(encoding="utf-8")
        all_rules = get_all_rules()
        missing = []
        for rule in all_rules:
            if rule.meta.id not in content:
                missing.append(rule.meta.id)
        assert missing == [], (
            f"{len(missing)} rules missing from docs/rules-reference.md: "
            + ", ".join(sorted(missing))
        )


class TestGeneratedTierScopeTables:
    """The tier/scope tables must match what gen_rules_reference.py renders now."""

    def test_rules_reference_table_current(self) -> None:
        gen = _load_gen_module()
        content = (ROOT / "docs" / "rules-reference.md").read_text(encoding="utf-8")
        assert gen.render_rule_table() in content, (
            "docs/rules-reference.md tier/scope table is stale. "
            "Run: uv run scripts/gen_rules_reference.py"
        )

    def test_readme_count_tables_current(self) -> None:
        gen = _load_gen_module()
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert gen.render_tier_counts() in readme, (
            "README.md tier counts are stale. Run: uv run scripts/gen_rules_reference.py"
        )
        assert gen.render_scope_counts() in readme, (
            "README.md scope counts are stale. Run: uv run scripts/gen_rules_reference.py"
        )
        assert gen.render_effect_counts() in readme, (
            "README.md effect counts are stale. Run: uv run scripts/gen_rules_reference.py"
        )

    def test_autonomy_rule_table_current(self) -> None:
        gen = _load_gen_module()
        content = (ROOT / "docs" / "rules-reference.md").read_text(encoding="utf-8")
        assert gen.render_autonomy_rules() in content, (
            "docs/rules-reference.md autonomy table is stale. "
            "Run: uv run scripts/gen_rules_reference.py"
        )

    def test_tool_matrix_current(self) -> None:
        gen = _load_gen_module()
        content = (ROOT / "docs" / "rules-reference.md").read_text(encoding="utf-8")
        assert gen.render_tool_matrix() in content, (
            "docs/rules-reference.md tool matrix is stale. "
            "Run: uv run scripts/gen_rules_reference.py"
        )


class TestDiscoveryTable:
    """The README discovery table must match what discoverers declare."""

    def test_readme_discovery_table_current(self) -> None:
        gen = _load_gen_module()
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        expected = gen.render_discovery_table()
        assert expected in readme, (
            "README.md discovery table is stale. Run: uv run scripts/gen_rules_reference.py"
        )


class TestCommandSurfaceSync:
    def test_claude_and_cursor_commands_have_same_names(self) -> None:
        claude_dir = ROOT / "commands"
        cursor_dir = ROOT / ".cursor" / "commands"
        if not claude_dir.exists() or not cursor_dir.exists():
            return
        claude_names = {p.stem for p in claude_dir.glob("*.md")}
        cursor_names = {p.stem for p in cursor_dir.glob("*.md")}
        assert claude_names == cursor_names, (
            f"Command surfaces have drifted. "
            f"Only in commands/: {claude_names - cursor_names}. "
            f"Only in .cursor/commands/: {cursor_names - claude_names}."
        )
