"""Tests for the permission-entry matching shared by the hooks permission rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness_eval.inspection.engine import lint_hooks
from harness_eval.inspection.rules.hooks._permissions import entry_covers, permission_lists
from harness_eval.inspection.rules.hooks.permission_contradiction import deny_covers_allow
from tests.inspection.rules._helpers import diags
from tests.inspection.rules.hooks._helpers import _settings

CONTRADICTION = "hooks/permission-contradiction"


class TestSharedPermissionMatching:
    """permission-contradiction keeps its behaviour on the shared helper."""

    def test_deny_covers_allow_is_the_shared_matcher(self) -> None:
        cases = [
            ("Bash(rm:*)", "Bash(rm:*)"),
            ("Bash", "Bash(git:*)"),
            ("Bash(*)", "Bash(git:*)"),
            ("Bash(git:*)", "Bash(git commit:*)"),
            ("Bash(git commit:*)", "Bash(git:*)"),
            ("Bash(rm:*)", "Bash(git:*)"),
            ("Edit", "Bash(git:*)"),
            ("not an entry(", "Bash"),
        ]
        for covering, covered in cases:
            assert deny_covers_allow(covering, covered) == entry_covers(covering, covered)
        assert entry_covers("Bash", "Bash(git:*)")
        assert not entry_covers("Bash(git commit:*)", "Bash(git:*)")

    @pytest.mark.parametrize(
        ("covering", "covered", "expected"),
        [
            # identical, bare tool, everything
            ("Bash(npm test)", "Bash(npm test)", True),
            ("Bash", "Bash(npm test)", True),
            ("Bash", "Bash", True),
            ("Bash(*)", "Bash(npm test)", True),
            ("Bash(npm test)", "Bash", False),
            ("Edit", "Bash(npm test)", False),
            # trailing wildcard after a space (or written `:*`): a word boundary
            ("Bash(npm run *)", "Bash(npm run build)", True),
            ("Bash(npm run:*)", "Bash(npm run build --watch)", True),
            ("Bash(npm run *)", "Bash(npm run)", True),
            ("Bash(npm run *)", "Bash(npm run test:*)", True),
            ("Bash(git:*)", "Bash(git commit *)", True),
            ("Bash(git:*)", "Bash(git c*)", True),
            ("Bash(npm run *)", "Bash(npm install)", False),
            ("Bash(npm run *)", "Bash(npm *)", False),
            ("Bash(ls *)", "Bash(lsof)", False),
            ("Bash(rm:*)", "Bash(rmdir:*)", False),
            ("Bash(git *)", "Bash(git* status)", False),
            # trailing wildcard without a space: a plain prefix
            ("Bash(ls*)", "Bash(lsof -i)", True),
            ("Bash(ls*)", "Bash(ls:*)", True),
            ("Bash(ls*)", "Bash(cat x)", False),
            # a wildcard elsewhere is decided for a literal command only
            ("Bash(git * main)", "Bash(git push origin main)", True),
            ("Bash(* --version)", "Bash(node --version)", True),
            ("Bash(git log * main)", "Bash(git log main)", False),
            ("Bash(* --help *)", "Bash(npm --help)", False),
            ("Bash(git * main)", "Bash(git push *)", False),
            # an exact command covers only itself
            ("Bash(npm run build)", "Bash(npm run build --watch)", False),
            # other tools: the same spec, or a directory subtree
            ("Edit(src/**)", "Edit(src/app/main.py)", True),
            ("Edit(src/**)", "Edit(src/app/**)", True),
            ("Edit(src/**)", "Edit(srcs/app.py)", False),
            ("Read(*.env)", "Read(./.env)", False),
            ("WebFetch(domain:example.com)", "WebFetch(domain:example.com)", True),
            ("WebFetch(domain:*.example.com)", "WebFetch(domain:api.example.com)", False),
            ("not an entry(", "Bash", False),
        ],
    )
    def test_strict_containment(self, covering: str, covered: str, expected: bool) -> None:
        assert entry_covers(covering, covered, strict=True) is expected

    def test_contradiction_ignores_a_malformed_ask_list(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path,
            {"permissions": {"allow": ["Bash(rm:*)"], "deny": ["Bash(rm:*)"], "ask": "oops"}},
        )
        assert len(diags(lint_hooks(p, {CONTRADICTION: "warning"}), CONTRADICTION)) == 1

    def test_permission_lists_shapes(self) -> None:
        assert permission_lists("") is None
        assert permission_lists("[1]") is None
        assert permission_lists('{"permissions": 3}') is None
        assert permission_lists("{}") == {"allow": [], "ask": [], "deny": []}
        assert permission_lists('{"permissions": {"allow": ["A", 2], "ask": {}}}') == {
            "allow": ["A"],
            "ask": None,
            "deny": [],
        }
