"""--since REF: report only the findings a change introduced, against a git revision."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli
from harness_eval.cli.autonomy import EXIT_REVIEW_REQUIRED, EXIT_USAGE
from harness_eval.since import SinceRefError, tree_at_ref

ONE = {"one": {"command": "npx", "args": ["-y", "some-mcp-server"]}}
TWO = {**ONE, "two": {"command": "npx", "args": ["-y", "other-mcp-server"]}}


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
            "-C",
            str(repo),
            *args,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return out.stdout


def _write_mcp(root: Path, servers: dict[str, Any]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))


def _commit_all(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


@pytest.fixture(autouse=True)
def _no_parent_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A test directory must never be mistaken for part of an enclosing checkout.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository whose HEAD has one unpinned MCP server; the working tree adds a second."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _write_mcp(root, ONE)
    _commit_all(root, "base: one finding")
    _write_mcp(root, TWO)
    return root


def _messages(data: Any) -> list[str]:
    found: list[str] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            if "rule" in o and "message" in o:
                found.append(o["message"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(data)
    return found


def _servers(messages: list[str]) -> set[str]:
    return {name for name in ("one", "two") for m in messages if f"'{name}'" in m}


# --- only the new finding is reported ------------------------------------------------


def test_security_since_reports_only_the_new_finding(repo: Path) -> None:
    result = CliRunner().invoke(
        cli, ["harness-security", str(repo), "--since", "HEAD", "--format", "json"]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert _servers(_messages(data["findings"])) == {"two"}
    assert data["since"]["suppressed"] == 1
    assert data["since"]["ref"] == "HEAD"
    assert len(data["since"]["revision"]) == 40


def test_lint_since_reports_only_the_new_finding(repo: Path) -> None:
    runner = CliRunner()
    full = runner.invoke(cli, ["harness-lint", str(repo), "--all", "--format", "json"])
    assert _servers(_messages(json.loads(full.stdout)["inspection"])) == {"one", "two"}

    result = runner.invoke(
        cli, ["harness-lint", str(repo), "--all", "--since", "HEAD", "--format", "json"]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert _servers(_messages(data["inspection"])) == {"two"}
    assert data["since"]["suppressed"] == 1


def test_lint_since_terminal_and_sarif_report_the_hidden_count(repo: Path) -> None:
    runner = CliRunner()
    terminal = runner.invoke(cli, ["harness-lint", str(repo), "--all", "--since", "HEAD"])
    assert terminal.exit_code == 0, terminal.output
    assert "1 pre-existing finding(s) hidden" in terminal.stdout

    sarif = runner.invoke(
        cli, ["harness-lint", str(repo), "--all", "--since", "HEAD", "--format", "sarif"]
    )
    doc = json.loads(sarif.stdout)
    run = doc["runs"][0]
    assert run["properties"]["harnessEval.since"]["suppressed"] == 1
    assert _servers([r["message"]["text"] for r in run["results"]]) == {"two"}


def test_autonomy_since_lists_the_old_finding_as_pre_existing(repo: Path) -> None:
    result = CliRunner().invoke(
        cli, ["harness-autonomy", str(repo), "--since", "HEAD", "--format", "json"]
    )
    assert result.exit_code == EXIT_REVIEW_REQUIRED, result.output
    data = json.loads(result.stdout)
    assert _servers(_messages(data["policy"])) == {"two"}
    assert _servers(_messages(data["pre_existing"])) == {"one"}
    since = data["evidence"]["since"]
    assert since["ref"] == "HEAD"
    assert since["pre_existing"] == 1
    assert "compare" not in data["evidence"]


def test_autonomy_since_terminal_names_the_ref(repo: Path) -> None:
    result = CliRunner().invoke(cli, ["harness-autonomy", str(repo), "--since", "HEAD"])
    assert result.exit_code == EXIT_REVIEW_REQUIRED
    assert "Pre-existing on the base, not counted (1)" in result.stdout
    assert "since: HEAD (" in result.stdout


def test_gate_since_reports_only_the_new_finding(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "skills" / "old").mkdir(parents=True)
    (root / "skills" / "old" / "SKILL.md").write_text("Just a body, no frontmatter.\n")
    _git(root, "init", "-q")
    _commit_all(root, "base")
    (root / "skills" / "new").mkdir()
    (root / "skills" / "new" / "SKILL.md").write_text("Just a body, no frontmatter.\n")

    result = CliRunner().invoke(
        cli, ["harness-gate", str(root), "--since", "HEAD", "--format", "json"]
    )
    assert result.exit_code == 1
    findings = json.loads(result.stdout)
    assert findings
    assert all("new" in Path(f["file"]).parts for f in findings)
    assert "pre-existing finding(s) hidden" in result.stderr


def test_security_since_sarif_carries_the_hidden_count(repo: Path) -> None:
    result = CliRunner().invoke(
        cli, ["harness-security", str(repo), "--since", "HEAD", "--format", "sarif"]
    )
    run = json.loads(result.stdout)["runs"][0]
    assert run["properties"]["harnessEval.since"]["suppressed"] == 1
    assert run["properties"]["harnessEval.since"]["ref"] == "HEAD"
    assert _servers([r["message"]["text"] for r in run["results"]]) == {"two"}


def test_gate_since_sarif_carries_the_hidden_count(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "skills" / "old").mkdir(parents=True)
    (root / "skills" / "old" / "SKILL.md").write_text("Just a body, no frontmatter.\n")
    _git(root, "init", "-q")
    _commit_all(root, "base")
    (root / "skills" / "new").mkdir()
    (root / "skills" / "new" / "SKILL.md").write_text("Just a body, no frontmatter.\n")

    result = CliRunner().invoke(
        cli, ["harness-gate", str(root), "--since", "HEAD", "--format", "sarif"]
    )
    run = json.loads(result.stdout)["runs"][0]
    assert run["properties"]["harnessEval.since"]["suppressed"] >= 1
    uris = [
        loc["physicalLocation"]["artifactLocation"]["uri"]
        for r in run["results"]
        for loc in r.get("locations", [])
    ]
    assert uris
    assert all("new/" in u for u in uris)


def test_autonomy_since_sarif_nests_since_under_autonomy(repo: Path) -> None:
    result = CliRunner().invoke(
        cli, ["harness-autonomy", str(repo), "--since", "HEAD", "--format", "sarif"]
    )
    assert result.exit_code == EXIT_REVIEW_REQUIRED, result.output
    props = json.loads(result.stdout)["runs"][0]["properties"]
    since = props["harnessEval.autonomy"]["since"]
    assert since["ref"] == "HEAD"
    assert since["pre_existing"] == 1
    assert "harnessEval.since" not in props


def test_since_a_second_commit(repo: Path) -> None:
    _commit_all(repo, "head: second finding")
    result = CliRunner().invoke(
        cli, ["harness-security", str(repo), "--since", "HEAD~1", "--format", "json"]
    )
    data = json.loads(result.stdout)
    assert _servers(_messages(data["findings"])) == {"two"}
    assert data["since"]["suppressed"] == 1

    unchanged = CliRunner().invoke(
        cli, ["harness-security", str(repo), "--since", "HEAD", "--format", "json"]
    )
    data = json.loads(unchanged.stdout)
    assert _messages(data["findings"]) == []
    assert data["since"]["suppressed"] == 2


def test_since_on_a_subdirectory_target(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _write_mcp(root / "team" / "setup", ONE)
    (root / "README.md").write_text("unrelated\n")
    _commit_all(root, "base")
    _write_mcp(root / "team" / "setup", TWO)

    result = CliRunner().invoke(
        cli,
        ["harness-security", str(root / "team" / "setup"), "--since", "HEAD", "--format", "json"],
    )
    data = json.loads(result.stdout)
    assert _servers(_messages(data["findings"])) == {"two"}
    assert data["since"]["suppressed"] == 1


def test_since_when_the_target_did_not_exist_at_ref(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    (root / "README.md").write_text("nothing yet\n")
    _commit_all(root, "base")
    _write_mcp(root / "new", TWO)

    result = CliRunner().invoke(
        cli, ["harness-security", str(root / "new"), "--since", "HEAD", "--format", "json"]
    )
    data = json.loads(result.stdout)
    assert _servers(_messages(data["findings"])) == {"one", "two"}
    assert data["since"]["suppressed"] == 0


def test_since_combines_with_baseline(repo: Path, tmp_path: Path) -> None:
    runner = CliRunner()
    baseline = tmp_path / "baseline.json"
    made = runner.invoke(cli, ["baseline", str(repo), "--output", str(baseline)])
    assert made.exit_code == 0, made.output
    # The baseline already covers both servers: nothing is left for --since to hide.
    result = runner.invoke(
        cli,
        [
            "harness-lint",
            str(repo),
            "--all",
            "--baseline",
            str(baseline),
            "--since",
            "HEAD",
            "--format",
            "json",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert _messages(data["inspection"]) == []
    assert data["since"]["suppressed"] == 0
    assert data["metadata"]["evidence"]["baseline"]["suppressed"] == 2


def test_since_leaves_the_working_tree_alone(repo: Path) -> None:
    before = _git(repo, "status", "--porcelain")
    worktrees = _git(repo, "worktree", "list")
    CliRunner().invoke(cli, ["harness-autonomy", str(repo), "--since", "HEAD"])
    assert _git(repo, "status", "--porcelain") == before
    assert _git(repo, "worktree", "list") == worktrees


# --- usage errors --------------------------------------------------------------------


def test_unknown_ref_is_a_usage_error(repo: Path) -> None:
    runner = CliRunner()
    auto = runner.invoke(cli, ["harness-autonomy", str(repo), "--since", "no-such-ref"])
    assert auto.exit_code == EXIT_USAGE
    assert "unknown git ref 'no-such-ref'" in auto.stderr

    for command in ("harness-lint", "harness-security", "harness-gate"):
        result = runner.invoke(cli, [command, str(repo), "--since", "no-such-ref"])
        assert result.exit_code == 2, (command, result.output)
        assert "unknown git ref" in result.stderr


def test_option_shaped_ref_is_rejected(repo: Path) -> None:
    result = CliRunner().invoke(cli, ["harness-autonomy", str(repo), "--since=--output=x"])
    assert result.exit_code == EXIT_USAGE
    assert "invalid git ref" in result.stderr


def test_not_a_git_repository_is_a_usage_error(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    _write_mcp(plain, ONE)
    runner = CliRunner()
    auto = runner.invoke(cli, ["harness-autonomy", str(plain), "--since", "HEAD"])
    assert auto.exit_code == EXIT_USAGE
    assert "not inside a git repository" in auto.stderr

    lint = runner.invoke(cli, ["harness-lint", str(plain), "--since", "HEAD"])
    assert lint.exit_code == 2
    assert "not inside a git repository" in lint.stderr


def test_since_and_compare_are_mutually_exclusive(repo: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    result = CliRunner().invoke(
        cli, ["harness-autonomy", str(repo), "--since", "HEAD", "--compare", str(other)]
    )
    assert result.exit_code == EXIT_USAGE
    assert "mutually exclusive" in result.stderr


def test_since_and_watch_are_rejected(repo: Path) -> None:
    result = CliRunner().invoke(cli, ["harness-lint", str(repo), "--since", "HEAD", "--watch"])
    assert result.exit_code == 2
    assert "--watch" in result.stderr


# --- materializing the revision ------------------------------------------------------


def test_tree_at_ref_applies_excludes_limits_and_cleans_up(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "docs").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Instructions\n")
    (root / ".env").write_text("TOKEN=not-really-a-secret\n")
    (root / "docs" / "skip.md").write_text("excluded\n")
    (root / "big.md").write_text("x" * 100)
    os.symlink("CLAUDE.md", root / "AGENTS.md")
    os.symlink("../../outside", root / "docs" / "escape")
    _git(root, "init", "-q")
    _commit_all(root, "base")

    with tree_at_ref(root, "HEAD", exclude=("docs/**",), max_file_bytes=50) as tree:
        base = tree.path
        assert base.name == root.name
        assert (base / "CLAUDE.md").read_text() == "# Instructions\n"
        assert not (base / ".env").exists()  # default credential exclude
        assert not (base / "docs" / "skip.md").exists()
        assert (base / "big.md").stat().st_size == 100  # placeholder keeps the size
        assert (base / "big.md").read_bytes() == b"\0" * 100
        assert (base / "AGENTS.md").is_symlink()
        assert (base / "AGENTS.md").read_text() == "# Instructions\n"
        assert not (base / "docs" / "escape").exists()
        assert not (base / "docs" / "escape").is_symlink()
    assert not base.exists()


def test_tree_at_ref_cleans_up_when_the_scan_fails(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    _write_mcp(root, ONE)
    _git(root, "init", "-q")
    _commit_all(root, "base")
    seen: list[Path] = []
    with pytest.raises(RuntimeError), tree_at_ref(root, "HEAD") as tree:
        seen.append(tree.path)
        raise RuntimeError("scan failed")
    assert seen and not seen[0].exists()


def test_tree_at_ref_errors(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(SinceRefError, match="not inside a git repository"):
        tree_at_ref(plain, "HEAD").__enter__()
    with pytest.raises(SinceRefError, match="invalid git ref"):
        tree_at_ref(plain, "-v").__enter__()


# --- rules that read the git index ---------------------------------------------------


def _hook_settings(root: Path, *commands: str) -> None:
    (root / ".claude").mkdir(parents=True, exist_ok=True)
    hooks = [{"type": "command", "command": c} for c in commands]
    (root / ".claude" / "settings.json").write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": hooks}]}}),
        encoding="utf-8",
    )


def _hook_script(root: Path, name: str) -> None:
    path = root / ".claude" / "hooks" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")


def test_tree_at_ref_records_the_modes_git_had(tmp_path: Path) -> None:
    from harness_eval.utils.git_index import MODE_EXECUTABLE, MODE_FILE, load_view

    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _hook_script(root, "plain.sh")
    _hook_script(root, "exec.sh")
    _git(root, "add", "-A")
    _git(root, "update-index", "--chmod=+x", ".claude/hooks/exec.sh")
    _git(root, "update-index", "--chmod=-x", ".claude/hooks/plain.sh")
    _git(root, "commit", "-q", "-m", "base")
    with tree_at_ref(root, "HEAD") as tree:
        view = load_view(tree.path)
        assert view is not None
        assert view.mode_of(tree.path / ".claude" / "hooks" / "exec.sh") == MODE_EXECUTABLE
        assert view.mode_of(tree.path / ".claude" / "hooks" / "plain.sh") == MODE_FILE


def test_autonomy_since_knows_a_non_executable_script_was_already_there(tmp_path: Path) -> None:
    """The exported base has no checkout of its own; without the recorded modes
    every finding of an index-reading rule would count as introduced."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _hook_settings(root, "./.claude/hooks/old.sh")
    _hook_script(root, "old.sh")
    _git(root, "add", "-A")
    _git(root, "update-index", "--chmod=-x", ".claude/hooks/old.sh")
    _git(root, "commit", "-q", "-m", "base")

    _hook_settings(root, "./.claude/hooks/old.sh", "./.claude/hooks/new.sh")
    _hook_script(root, "new.sh")
    _git(root, "add", "-A")
    _git(root, "update-index", "--chmod=-x", ".claude/hooks/new.sh")

    result = CliRunner().invoke(
        cli, ["harness-autonomy", str(root), "--since", "HEAD", "--format", "json"]
    )
    data = json.loads(result.stdout)
    rule = "cross/script-not-executable"
    introduced = [f["data"]["path"] for f in data["blocking"] if f["rule"] == rule]
    earlier = [f["data"]["path"] for f in data["pre_existing"] if f["rule"] == rule]
    assert introduced == ["./.claude/hooks/new.sh"]
    assert earlier == ["./.claude/hooks/old.sh"]
