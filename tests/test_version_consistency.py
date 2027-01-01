"""Test that version strings are consistent across all distribution artifacts."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Patterns that represent version pins in docs and demo files.
# These must stay in sync with the patterns in scripts/release.py.
_ACTION_PIN_RE = re.compile(r"harness-eval@v(\d+\.\d+\.\d+)")
_UVX_PIN_RE = re.compile(r"uvx harness-eval@(\d+\.\d+\.\d+)")
_DEMO_VERSION_RE = re.compile(r"harness-eval,? version (\d+\.\d+\.\d+)")
_DEMO_MADE_RE = re.compile(r"harness-eval (\d+\.\d+\.\d+)")


def _read_pyproject_version() -> str:
    text = (ROOT / "pyproject.toml").read_text()
    match = re.search(r'^version\s*=\s*"(.+?)"', text, re.MULTILINE)
    assert match, "Could not find version in pyproject.toml"
    return match.group(1)


def test_marketplace_json_version_matches_pyproject() -> None:
    expected = _read_pyproject_version()
    marketplace = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    actual = marketplace["plugins"][0]["version"]
    assert actual == expected, (
        f"marketplace.json version ({actual}) does not match "
        f"pyproject.toml ({expected}). Run: uv run scripts/release.py"
    )


def test_plugin_json_version_matches_pyproject() -> None:
    expected = _read_pyproject_version()
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    actual = plugin["version"]
    assert actual == expected, (
        f"plugin.json version ({actual}) does not match "
        f"pyproject.toml ({expected}). Run: uv run scripts/release.py"
    )


def test_package_dunder_version_matches_pyproject() -> None:
    from harness_eval import __version__

    expected = _read_pyproject_version()
    assert __version__ == expected, (
        f"harness_eval.__version__ ({__version__}) does not match pyproject.toml ({expected})"
    )


def test_tekton_version_matches_pyproject() -> None:
    expected = _read_pyproject_version()
    text = (ROOT / "tekton" / "task-harness-eval.yaml").read_text()
    match = re.search(r'app\.kubernetes\.io/version:\s*"(.+?)"', text)
    assert match, "Could not find app.kubernetes.io/version in tekton/task-harness-eval.yaml"
    assert match.group(1) == expected, (
        f"Tekton version label ({match.group(1)}) does not match pyproject.toml ({expected})"
    )


# ---------------------------------------------------------------------------
# Doc / demo version-pin consistency
# ---------------------------------------------------------------------------


def _collect_doc_pin_files() -> list[Path]:
    """Return doc and demo files that may contain version pins."""
    files: list[Path] = []
    readme = ROOT / "README.md"
    if readme.exists():
        files.append(readme)
    docs_dir = ROOT / "docs"
    if docs_dir.is_dir():
        files.extend(sorted(docs_dir.glob("*.md")))
    demo_dir = ROOT / "demo"
    if demo_dir.is_dir():
        for pattern in ("*.md", "*.sh"):
            files.extend(sorted(demo_dir.glob(pattern)))
    return files


def _scan_pins(path: Path, *, is_demo: bool) -> list[tuple[str, str]]:
    """Return ``(pattern_name, matched_version)`` pairs found in *path*.

    ``is_demo`` controls whether prose-style pins (``harness-eval X.Y.Z``)
    are searched — they only make sense in ``demo/`` files.
    """
    text = path.read_text(encoding="utf-8")
    hits: list[tuple[str, str]] = []
    for m in _ACTION_PIN_RE.finditer(text):
        hits.append(("action-pin", m.group(1)))
    for m in _UVX_PIN_RE.finditer(text):
        hits.append(("uvx-pin", m.group(1)))
    if is_demo:
        for m in _DEMO_VERSION_RE.finditer(text):
            hits.append(("demo-version", m.group(1)))
        for m in _DEMO_MADE_RE.finditer(text):
            hits.append(("demo-made", m.group(1)))
    return hits


def test_doc_and_demo_pins_match_pyproject() -> None:
    """Every version pin in README.md, docs/*.md, and demo/ must match
    the version declared in pyproject.toml.

    Pins are found by pattern, not from a fixed file list, so a new doc
    that adds a pin is caught automatically.
    """
    expected = _read_pyproject_version()
    demo_dir = ROOT / "demo"
    mismatches: list[str] = []

    for path in _collect_doc_pin_files():
        is_demo = demo_dir.is_dir() and path.is_relative_to(demo_dir)
        for name, ver in _scan_pins(path, is_demo=is_demo):
            if ver != expected:
                rel = path.relative_to(ROOT)
                mismatches.append(f"  {rel}: {name} has {ver}, expected {expected}")

    assert not mismatches, (
        "Version pins do not match pyproject.toml "
        f"({expected}):\n"
        + "\n".join(mismatches)
        + "\n\nRun: uv run scripts/release.py <patch|minor|major>"
    )


# ---------------------------------------------------------------------------
# Bump test — verify that release.py updates every pin
# ---------------------------------------------------------------------------

# Files to copy into the temporary tree for the bump test.
_BUMP_TEST_SOURCES = [
    Path("pyproject.toml"),
    Path("README.md"),
    Path("docs"),
    Path("demo/README.md"),
    Path("demo/regenerate.sh"),
]


def _copy_tree_subset(src_root: Path, dst_root: Path) -> None:
    """Copy the subset of the repo needed for the bump test."""
    for rel in _BUMP_TEST_SOURCES:
        src = src_root / rel
        dst = dst_root / rel
        if src.is_dir():
            shutil.copytree(src, dst)
        elif src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


def test_release_bumps_all_doc_pins(tmp_path: Path) -> None:
    """Run the bump function on a temporary copy and verify that all
    version pins changed and that no other lines were modified.
    """
    import sys

    # Import the release script's functions.
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from release import update_doc_pins
    finally:
        sys.path.pop(0)

    _copy_tree_subset(ROOT, tmp_path)
    current_version = _read_pyproject_version()
    new_version = "99.0.0"

    # Snapshot every file before the bump.
    before: dict[str, list[str]] = {}
    for path in sorted(tmp_path.rglob("*")):
        if path.is_file():
            before[str(path.relative_to(tmp_path))] = path.read_text(encoding="utf-8").splitlines(
                keepends=True
            )

    # Run the bump.
    changed = update_doc_pins(new_version, dry_run=False, root=tmp_path)
    assert changed, "update_doc_pins reported no changed files"

    # Every file that had a pin must appear in ``changed``.
    changed_rels = {str(p.relative_to(tmp_path)) for p in changed}

    # After the bump, no pin should reference the old version.
    demo_dir = tmp_path / "demo"
    remaining_old: list[str] = []
    for path in changed:
        for name, ver in _scan_pins(path, is_demo=path.is_relative_to(demo_dir)):
            if ver == current_version:
                remaining_old.append(f"  {path.relative_to(tmp_path)}: {name} still {ver}")
            elif ver != new_version:
                remaining_old.append(f"  {path.relative_to(tmp_path)}: {name} has unexpected {ver}")
    assert not remaining_old, "Some pins were not updated:\n" + "\n".join(remaining_old)

    # Verify that only lines containing a version pin changed.
    for rel_str, old_lines in before.items():
        path = tmp_path / rel_str
        if not path.exists():
            continue
        new_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        if rel_str not in changed_rels:
            assert old_lines == new_lines, (
                f"File {rel_str} was modified but not in the changed list"
            )
            continue
        # For changed files, every differing line must be explained by
        # a version substitution.
        for i, (old, new) in enumerate(zip(old_lines, new_lines, strict=False), start=1):
            if old != new:
                normalized = new.replace(new_version, current_version)
                assert normalized == old, (
                    f"{rel_str}:{i}: unexpected diff\n  old: {old.rstrip()}\n  new: {new.rstrip()}"
                )
