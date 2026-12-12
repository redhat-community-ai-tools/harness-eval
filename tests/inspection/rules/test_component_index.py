"""Tests for inspection/rules/_component_index module."""

from __future__ import annotations


class TestGlobSkillReferences:
    def test_glob_reference_matches_skill_paths(self):
        from harness_eval.inspection.rules._component_index import resolve_skill_reference

        idx = {
            "skills": {"churn-prevention", "growth-marketer"},
            "plugins": set(),
            "skill_paths": {"business-growth/churn-prevention", "marketing/growth-marketer"},
        }
        assert resolve_skill_reference("business-growth/*", idx) is None
        assert resolve_skill_reference("growth-*", idx) is None
        assert resolve_skill_reference("sales/*", idx) == "missing"
        assert resolve_skill_reference("nothing-here", idx) == "missing"
