"""Tests for baseline snapshot and filtering."""

from __future__ import annotations

from harness_eval.baseline import create_baseline, filter_baselined, filter_pre_existing
from harness_eval.inspection.types import (
    Finding,
    FixSuggestion,
    InspectionResult,
    Location,
    RuleCategory,
    Severity,
)


def _make_finding(rule_id: str, file: str, message: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=Severity.ERROR,
        message=message,
        location=Location(file=file, start_line=1),
        category=RuleCategory.SECURITY,
    )


def _make_result(findings: list[Finding]) -> InspectionResult:
    return InspectionResult(
        target_path="/tmp/test",
        target_name="test-skill",
        tokens=100,
        diagnostics=findings,
        error_count=len(findings),
    )


class TestCreateBaseline:
    def test_captures_findings(self) -> None:
        f1 = _make_finding("security/cred", "skill.md", "cred access")
        f2 = _make_finding("security/exfil", "skill.md", "data exfil")
        result = _make_result([f1, f2])
        baseline = create_baseline([result])

        assert baseline["version"] == "1.0"
        assert len(baseline["findings"]) == 2
        assert all(
            "rule_id" in f and "file" in f and "message_hash" in f for f in baseline["findings"]
        )

    def test_empty_results_produce_empty_baseline(self) -> None:
        result = _make_result([])
        baseline = create_baseline([result])
        assert baseline["findings"] == []


class TestFilterBaselined:
    def test_removes_known_findings(self) -> None:
        f1 = _make_finding("security/cred", "skill.md", "cred access")
        results = [_make_result([f1])]
        baseline = create_baseline(results)

        filtered = filter_baselined(results, baseline)
        assert all(len(r.diagnostics) == 0 for r in filtered)

    def test_keeps_new_findings(self) -> None:
        f1 = _make_finding("security/cred", "skill.md", "cred access")
        baseline = create_baseline([_make_result([f1])])

        f2 = _make_finding("security/exfil", "other.md", "new finding")
        new_results = [_make_result([f1, f2])]

        filtered = filter_baselined(new_results, baseline)
        remaining = [d for r in filtered for d in r.diagnostics]
        assert len(remaining) == 1
        assert remaining[0].message == "new finding"

    def test_empty_baseline_keeps_all(self) -> None:
        f1 = _make_finding("security/cred", "skill.md", "cred access")
        results = [_make_result([f1])]
        baseline = {"version": "1.0", "findings": []}

        filtered = filter_baselined(results, baseline)
        remaining = [d for r in filtered for d in r.diagnostics]
        assert len(remaining) == 1

    def test_recalculates_counts(self) -> None:
        f1 = _make_finding("security/cred", "skill.md", "cred access")
        f2 = _make_finding("security/exfil", "other.md", "data exfil")
        results = [_make_result([f1, f2])]
        baseline = create_baseline([_make_result([f1])])

        filtered = filter_baselined(results, baseline)
        assert filtered[0].error_count == 1

    def test_keeps_the_counts_it_does_not_filter(self) -> None:
        """Baselining recounts what it filters and leaves the rest alone (#233)."""
        from dataclasses import replace

        known = _make_finding("security/cred", "skill.md", "cred access")
        fixable = replace(
            _make_finding("frontmatter/name", "skill.md", "bad name"),
            fix=FixSuggestion(description="rename", replacement="good-name"),
        )
        hidden = replace(
            _make_finding("security/exfil", "skill.md", "hidden"),
            fix=FixSuggestion(description="remove"),
            suppressed=True,
        )
        baseline = create_baseline([_make_result([known])])
        result = replace(
            _make_result([known, fixable, hidden]),
            fixable_count=1,
            suppression_count=3,
            suppressed_diagnostics=[hidden],
            target_type="command",
        )

        (filtered,) = filter_baselined([result], baseline)

        assert [d.rule_id for d in filtered.diagnostics] == ["frontmatter/name", "security/exfil"]
        assert filtered.fixable_count == 1
        assert filtered.suppression_count == 3
        assert filtered.suppressed_diagnostics == [hidden]
        assert filtered.target_type == "command"

    def test_fixable_count_drops_with_a_baselined_fixable_finding(self) -> None:
        from dataclasses import replace

        fixable = replace(
            _make_finding("frontmatter/name", "skill.md", "bad name"),
            fix=FixSuggestion(description="rename", replacement="good-name"),
        )
        result = replace(_make_result([fixable]), fixable_count=1)
        baseline = create_baseline([result])

        (filtered,) = filter_baselined([result], baseline)

        assert filtered.diagnostics == []
        assert filtered.fixable_count == 0


class TestFilterPreExisting:
    def test_fixable_count_leaves_out_suppressed_findings(self) -> None:
        """A suppressed finding is not offered for auto-fix, so it is not counted (#251)."""
        from dataclasses import replace

        fix = FixSuggestion(description="rename", replacement="good-name")
        shown = replace(_make_finding("frontmatter/name", "a.md", "bad name"), fix=fix)
        hidden = replace(
            _make_finding("frontmatter/name", "b.md", "bad name"), fix=fix, suppressed=True
        )
        known = replace(_make_finding("frontmatter/name", "c.md", "bad name"), fix=fix)

        filtered, dropped = filter_pre_existing(
            [_make_result([shown, hidden, known])],
            [_make_result([known])],
            scan_root="/tmp/test",
            base_root="/tmp/test",
        )

        assert dropped == 1
        assert filtered[0].diagnostics == [shown, hidden]
        assert filtered[0].fixable_count == 1
