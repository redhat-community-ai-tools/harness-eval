"""cross/script-untracked and cross/script-not-executable: facts about the
scripts a hooks file or MCP configuration runs, read from the git index."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from harness_eval.config.presets import autonomy_rules, gate_rules, lint_rules
from harness_eval.inspection.rules.cross._local_refs import _command_words, on_disk_spelling
from tests._gitrepo import commit_all, git, init_repo, requires_git, set_executable, write
from tests.inspection.rules._helpers import diags, listed_rule, scan

UNTRACKED = "cross/script-untracked"
NOT_EXECUTABLE = "cross/script-not-executable"
RULES = {UNTRACKED: "error", NOT_EXECUTABLE: "error"}

pytestmark = requires_git


def _hooks(*commands: str) -> str:
    return json.dumps(
        {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": c} for c in commands],
                    }
                ]
            }
        }
    )


def _repo(tmp_path: Path, *commands: str) -> Path:
    repo = init_repo(tmp_path / "repo")
    write(repo, ".claude/settings.json", _hooks(*commands))
    return repo


def _found(repo: Path, rule: str) -> list:
    return diags(scan(repo, RULES), rule)


class TestRegistration:
    @pytest.mark.parametrize("rule", [UNTRACKED, NOT_EXECUTABLE])
    def test_block_provisional_on_hooks_and_mcp(self, rule: str) -> None:
        entry = listed_rule(rule)
        assert entry["effect"] == "block"
        assert entry["tier"] == "provisional"
        assert entry["scope"] == "FILE_FS"
        assert entry["target"] == "hooks,mcp_config"

    @pytest.mark.parametrize("rule", [UNTRACKED, NOT_EXECUTABLE])
    def test_selected_by_autonomy_not_by_default_gate_or_lint(self, rule: str) -> None:
        assert rule in autonomy_rules()
        assert rule not in gate_rules()
        assert rule in gate_rules(include_provisional=True)
        assert rule not in lint_rules()


class TestUntracked:
    def test_script_on_disk_but_not_in_git(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "python3 .claude/hooks/check.py")
        commit_all(repo)
        write(repo, ".claude/hooks/check.py", "print(1)\n")
        found = _found(repo, UNTRACKED)
        assert len(found) == 1
        assert found[0].data == {"path": ".claude/hooks/check.py"}
        assert Path(found[0].location.file).name == "settings.json"

    def test_tracked_script_is_fine(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "python3 .claude/hooks/check.py")
        write(repo, ".claude/hooks/check.py", "print(1)\n")
        commit_all(repo)
        assert _found(repo, UNTRACKED) == []

    def test_staged_script_counts_as_tracked(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "python3 .claude/hooks/check.py")
        commit_all(repo)
        write(repo, ".claude/hooks/check.py", "print(1)\n")
        git(repo, "add", ".claude/hooks/check.py")
        assert _found(repo, UNTRACKED) == []

    def test_silent_when_the_configuration_itself_is_not_committed(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "python3 .claude/hooks/check.py")
        write(repo, "README.md", "x\n")
        git(repo, "add", "README.md")
        git(repo, "commit", "-q", "-m", "readme only")
        write(repo, ".claude/hooks/check.py", "print(1)\n")
        assert _found(repo, UNTRACKED) == []

    def test_silent_outside_a_checkout(self, tmp_path: Path) -> None:
        root = tmp_path / "plain"
        write(root, ".claude/settings.json", _hooks("python3 .claude/hooks/check.py"))
        write(root, ".claude/hooks/check.py", "print(1)\n")
        assert _found(root, UNTRACKED) == []
        assert _found(root, NOT_EXECUTABLE) == []

    def test_missing_script_is_left_to_the_existence_rule(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "python3 .claude/hooks/gone.py")
        commit_all(repo)
        assert _found(repo, UNTRACKED) == []

    def test_optional_local_script_behind_a_file_test(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "[ -x ./.claude/hooks/local.sh ] && ./.claude/hooks/local.sh")
        commit_all(repo)
        write(repo, ".claude/hooks/local.sh", "#!/bin/sh\n")
        assert _found(repo, UNTRACKED) == []
        assert _found(repo, NOT_EXECUTABLE) == []

    def test_mcp_server_script(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        write(
            repo,
            ".mcp.json",
            json.dumps({"mcpServers": {"a": {"command": "node", "args": ["./tools/server.js"]}}}),
        )
        commit_all(repo)
        write(repo, "tools/server.js", "//\n")
        found = _found(repo, UNTRACKED)
        assert [d.data for d in found] == [{"path": "./tools/server.js"}]

    def test_script_in_a_nested_checkout_is_judged_by_its_own_index(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "python3 vendor-hooks/check.py")
        commit_all(repo)
        inner = init_repo(repo / "vendor-hooks")
        write(inner, "check.py", "print(1)\n")
        commit_all(inner)
        assert _found(repo, UNTRACKED) == []


class TestNotExecutable:
    def _one(self, tmp_path: Path, command: str, executable: bool) -> Path:
        repo = _repo(tmp_path, command)
        write(repo, ".claude/hooks/guard.sh", "#!/bin/sh\nexit 0\n")
        git(repo, "add", "-A")
        set_executable(repo, ".claude/hooks/guard.sh", executable)
        git(repo, "commit", "-q", "-m", "init")
        return repo

    @pytest.mark.parametrize(
        "command",
        [
            "./.claude/hooks/guard.sh",
            '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh --flag',
            "${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.sh",
            "FOO=1 ./.claude/hooks/guard.sh",
            "cd . && exec ./.claude/hooks/guard.sh",
            "echo start; ./.claude/hooks/guard.sh | tee log",
        ],
    )
    def test_executed_directly_without_the_bit(self, tmp_path: Path, command: str) -> None:
        repo = self._one(tmp_path, command, executable=False)
        found = _found(repo, NOT_EXECUTABLE)
        assert [d.message_id for d in found] == ["not_executable"]

    @pytest.mark.parametrize(
        "command",
        [
            "bash ./.claude/hooks/guard.sh",
            "sh .claude/hooks/guard.sh",
            'bash "$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh',
            "source ./.claude/hooks/guard.sh",
        ],
    )
    def test_handed_to_an_interpreter_needs_no_bit(self, tmp_path: Path, command: str) -> None:
        repo = self._one(tmp_path, command, executable=False)
        assert _found(repo, NOT_EXECUTABLE) == []

    def test_executable_in_the_index_is_fine(self, tmp_path: Path) -> None:
        repo = self._one(tmp_path, "./.claude/hooks/guard.sh", executable=True)
        assert _found(repo, NOT_EXECUTABLE) == []

    def test_the_index_decides_not_the_working_tree(self, tmp_path: Path) -> None:
        # Unpacking an archive or checking out on Windows loses the bit on disk;
        # what a clone gets is what git recorded.
        repo = self._one(tmp_path, "./.claude/hooks/guard.sh", executable=True)
        (repo / ".claude/hooks/guard.sh").chmod(0o644)
        assert _found(repo, NOT_EXECUTABLE) == []

    def test_mcp_command_path(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        write(repo, ".mcp.json", json.dumps({"mcpServers": {"a": {"command": "./bin-src/run.sh"}}}))
        write(repo, "bin-src/run.sh", "#!/bin/sh\n")
        git(repo, "add", "-A")
        set_executable(repo, "bin-src/run.sh", False)
        git(repo, "commit", "-q", "-m", "init")
        found = _found(repo, NOT_EXECUTABLE)
        assert [d.data for d in found] == [{"path": "./bin-src/run.sh"}]
        assert Path(found[0].location.file).name == ".mcp.json"

    @pytest.mark.skipif(
        os.name == "nt", reason="not checked where a checkout converts line endings"
    )
    def test_crlf_interpreter_line(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "./.claude/hooks/guard.sh", "./.claude/hooks/lf.sh")
        write(repo, ".claude/hooks/guard.sh", b"#!/bin/bash\r\necho hi\r\n")
        write(repo, ".claude/hooks/lf.sh", b"#!/bin/bash\necho hi\n")
        git(repo, "add", "-A")
        set_executable(repo, ".claude/hooks/guard.sh")
        set_executable(repo, ".claude/hooks/lf.sh")
        git(repo, "commit", "-q", "-m", "init")
        found = _found(repo, NOT_EXECUTABLE)
        assert [(d.message_id, d.data) for d in found] == [
            ("crlf_interpreter_line", {"path": "./.claude/hooks/guard.sh"})
        ]

    @pytest.mark.skipif(
        os.name == "nt", reason="not checked where a checkout converts line endings"
    )
    def test_crlf_is_reported_outside_a_checkout_too(self, tmp_path: Path) -> None:
        root = tmp_path / "plain"
        write(root, ".claude/settings.json", _hooks("./.claude/hooks/guard.sh"))
        write(root, ".claude/hooks/guard.sh", b"#!/usr/bin/env python3\r\nprint(1)\r\n")
        assert [d.message_id for d in _found(root, NOT_EXECUTABLE)] == ["crlf_interpreter_line"]

    @pytest.mark.skipif(
        os.name == "nt", reason="not checked where a checkout converts line endings"
    )
    def test_crlf_does_not_matter_when_an_interpreter_reads_the_file(self, tmp_path: Path) -> None:
        root = tmp_path / "plain"
        write(root, ".claude/settings.json", _hooks("python3 .claude/hooks/guard.py"))
        write(root, ".claude/hooks/guard.py", b"#!/usr/bin/env python3\r\nprint(1)\r\n")
        assert _found(root, NOT_EXECUTABLE) == []


class TestCommandWords:
    def test_first_word_of_each_shell_segment(self) -> None:
        executed, guarded = _command_words("A=1 ./a.sh && bash ./b.sh; ./c.sh | tee log")
        assert {"./a.sh", "bash", "./c.sh", "tee"} == executed
        assert guarded == set()

    def test_file_test_marks_its_operand(self) -> None:
        executed, guarded = _command_words("[ -f ./x.sh ] && ./x.sh || true")
        assert "./x.sh" in guarded
        assert "./x.sh" in executed

    def test_unbalanced_quote_yields_nothing(self) -> None:
        assert _command_words("./a.sh 'oops") == (set(), set())


class TestOnDiskSpelling:
    def test_same_spelling(self, tmp_path: Path) -> None:
        write(tmp_path, "scripts/run.sh")
        assert on_disk_spelling(tmp_path, tmp_path / "scripts" / "run.sh") is None

    def test_different_case(self, tmp_path: Path) -> None:
        write(tmp_path, "scripts/run.sh")
        assert on_disk_spelling(tmp_path, tmp_path / "Scripts" / "Run.sh") == "scripts/run.sh"

    def test_nothing_matches(self, tmp_path: Path) -> None:
        write(tmp_path, "scripts/run.sh")
        assert on_disk_spelling(tmp_path, tmp_path / "scripts" / "other.sh") is None

    def test_outside_the_root(self, tmp_path: Path) -> None:
        assert on_disk_spelling(tmp_path / "a", tmp_path / "b" / "x.sh") is None
