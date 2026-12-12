"""Tests for the slash-invocation extraction in content/_skill_refs."""

from __future__ import annotations

from harness_eval.inspection.rules.content._skill_refs import (
    extract_references,
    iter_slash_invocations,
)


class TestSlashInvocationIterator:
    def test_offsets_point_at_the_slash(self) -> None:
        body = "First run /alpha.\n- /beta now\nSee /gamma later.\n"
        found = list(iter_slash_invocations(body))
        assert [name for name, _ in found] == ["alpha", "beta"]
        assert all(body[offset] == "/" for _, offset in found)

    def test_verb_only_drops_line_start_tokens(self) -> None:
        body = "First run /alpha.\n- /beta now\n/gamma\n"
        assert [n for n, _ in iter_slash_invocations(body, verb_only=True)] == ["alpha"]

    def test_extract_references_is_unchanged_by_the_refactor(self) -> None:
        body = (
            "Run /alpha then invoke `/beta`.\n- /gamma\nTell the user to run /delta.\n"
            'Print "Run /epsilon".\nSee /docs/api and /setup.py.\nRun /self-skill.\n'
        )
        assert extract_references(body, "self-skill") == {"alpha", "beta", "gamma"}
