"""Tests for analysis/system module."""

from __future__ import annotations


class TestContextUtilizationSuppressed:
    def test_no_model_specific_findings(self) -> None:
        """Verify analyze_system does not produce model-specific context window findings."""
        from harness_eval.analysis.system import analyze_system
        from harness_eval.core.types import Setup

        setup = Setup(
            name="test",
            path="/tmp/test",
            fingerprint="abc",
            components=[],
            total_tokens=50000,
        )
        report = analyze_system(setup)
        for finding in report.findings:
            assert "context window" not in finding.lower()
            assert "token window" not in finding.lower()
            assert "Context critical" not in finding
            assert "Context pressure" not in finding
            assert "Always-loaded pressure on" not in finding
