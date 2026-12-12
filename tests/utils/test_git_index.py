"""The git index is read from the filesystem and agrees with git itself."""

from __future__ import annotations

from pathlib import Path

from harness_eval.utils.git_index import (
    MODE_EXECUTABLE,
    MODE_FILE,
    MODE_SYMLINK,
    build_index,
    find_worktree,
    load_view,
    parse_index,
)
from tests._gitrepo import git, init_repo, requires_git, set_executable, write

pytestmark = requires_git


def _git_modes(repo: Path) -> dict[str, int]:
    out = git(repo, "ls-files", "-s", "-z")
    modes: dict[str, int] = {}
    for record in out.split("\0"):
        if record:
            meta, path = record.split("\t", 1)
            modes[path] = int(meta.split()[0], 8)
    return modes


def _repo(tmp_path: Path) -> Path:
    repo = init_repo(tmp_path / "repo")
    write(repo, "hooks/run.sh", "#!/bin/sh\n")
    write(repo, "hooks/plain.sh", "#!/bin/sh\n")
    write(repo, "dir with space/note.txt", "x\n")
    for i in range(30):  # enough shared prefixes for version 4 to compress
        write(repo, f"src/pkg/module_{i:02d}.py", f"{i}\n")
    git(repo, "add", "-A")
    set_executable(repo, "hooks/run.sh")
    set_executable(repo, "hooks/plain.sh", False)
    git(repo, "commit", "-q", "-m", "init")
    return repo


class TestParseAgainstGit:
    def test_version_2_matches_ls_files(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        view = load_view(repo)
        assert view is not None
        assert dict(view.modes) == _git_modes(repo)
        assert view.modes["hooks/run.sh"] == MODE_EXECUTABLE
        assert view.modes["hooks/plain.sh"] == MODE_FILE

    def test_version_3_with_an_intent_to_add_entry(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        write(repo, "later.sh", "#!/bin/sh\n")
        git(repo, "add", "-N", "later.sh")  # extended flags make git write version 3
        view = load_view(repo)
        assert view is not None
        assert dict(view.modes) == _git_modes(repo)
        assert "later.sh" in view.modes

    def test_version_4_prefix_compression(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        git(repo, "update-index", "--index-version", "4")
        assert (repo / ".git" / "index").read_bytes()[4:8] == b"\x00\x00\x00\x04"
        view = load_view(repo)
        assert view is not None
        assert dict(view.modes) == _git_modes(repo)

    def test_split_index_is_not_guessed_at(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        git(repo, "update-index", "--split-index")
        assert load_view(repo) is None


class TestParseDefensively:
    def test_not_an_index(self) -> None:
        assert parse_index(b"") is None
        assert parse_index(b"not an index file at all, just some bytes") is None

    def test_unknown_version(self) -> None:
        data = bytearray(build_index({"a": MODE_FILE}))
        data[7] = 9
        assert parse_index(bytes(data)) is None

    def test_truncated(self, tmp_path: Path) -> None:
        data = build_index({f"dir/file_{i}": MODE_FILE for i in range(5)})
        for cut in (13, len(data) // 2, len(data) - 21):
            assert parse_index(data[:cut]) is None

    def test_entry_count_larger_than_the_file(self) -> None:
        data = bytearray(build_index({"a": MODE_FILE}))
        data[8:12] = (1000).to_bytes(4, "big")
        assert parse_index(bytes(data)) is None


class TestBuildIndex:
    def test_round_trip(self) -> None:
        modes = {"a/x.sh": MODE_EXECUTABLE, "b.txt": MODE_FILE, "link": MODE_SYMLINK}
        assert parse_index(build_index(modes)) == modes

    def test_every_padding_length(self) -> None:
        modes = {"p" * n: MODE_FILE for n in range(1, 20)}
        assert parse_index(build_index(modes)) == modes

    def test_git_reads_what_was_built(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "r")
        (repo / ".git" / "index").write_bytes(
            build_index({"x.sh": MODE_EXECUTABLE, "y": MODE_FILE})
        )
        assert _git_modes(repo) == {"x.sh": MODE_EXECUTABLE, "y": MODE_FILE}


class TestView:
    def test_untracked_file_has_mode_zero(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        write(repo, "new.sh", "#!/bin/sh\n")
        view = load_view(repo / "hooks")
        assert view is not None
        assert view.mode_of(repo / "new.sh") == 0
        assert view.mode_of(repo / "hooks" / "run.sh") == MODE_EXECUTABLE

    def test_path_outside_the_checkout_is_unknown(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        view = load_view(repo)
        assert view is not None
        assert view.mode_of(tmp_path / "elsewhere.sh") is None

    def test_no_checkout(self, tmp_path: Path) -> None:
        plain = tmp_path / "plain"
        plain.mkdir()
        assert find_worktree(plain) is None
        assert load_view(plain) is None

    def test_gitdir_file_is_followed(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        linked = tmp_path / "linked"
        git(repo, "worktree", "add", "-q", str(linked), "-b", "other")
        found = find_worktree(linked / "hooks")
        assert found is not None
        assert found[0] == linked
        view = load_view(linked)
        assert view is not None
        assert view.modes["hooks/run.sh"] == MODE_EXECUTABLE
