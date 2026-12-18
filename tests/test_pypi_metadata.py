"""Tests for PyPI package metadata: project URLs and README link rewriting."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _parse_pyproject_urls() -> dict[str, str]:
    """Return the [project.urls] table from pyproject.toml."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    urls: dict[str, str] = {}
    in_urls = False
    for line in text.splitlines():
        if line.strip() == "[project.urls]":
            in_urls = True
            continue
        if in_urls:
            if line.startswith("["):
                break
            match = re.match(r'^(\w+)\s*=\s*"(.+)"', line)
            if match:
                urls[match.group(1)] = match.group(2)
    return urls


class TestProjectUrls:
    """Verify [project.urls] entries in pyproject.toml."""

    REQUIRED_KEYS = ("Homepage", "Documentation", "Changelog", "Issues")

    def test_all_required_keys_present(self) -> None:
        urls = _parse_pyproject_urls()
        for key in self.REQUIRED_KEYS:
            assert key in urls, f"[project.urls] is missing '{key}'"

    def test_all_values_are_https(self) -> None:
        urls = _parse_pyproject_urls()
        for key, url in urls.items():
            assert url.startswith("https://"), f"[project.urls] {key} is not an https URL: {url}"


# Pattern that matches a Markdown link whose target is relative (not http(s)).
_RELATIVE_LINK_RE = re.compile(r"\]\((?!https?://)[^)]+\)")


def _render_readme() -> str:
    """Render the README through hatch-fancy-pypi-readme substitutions.

    Uses the library's own config loader and builder to apply the
    substitutions defined in pyproject.toml, with the real project version.
    Skips if hatch-fancy-pypi-readme is not installed.
    """
    try:
        from hatch_fancy_pypi_readme._builder import build_text
        from hatch_fancy_pypi_readme._config import load_and_validate_config
    except ImportError:
        pytest.skip("hatch-fancy-pypi-readme not installed")

    # Load the pyproject.toml config using the same loader the build uses
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib  # type: ignore[no-redef]

    pyproject_text = (ROOT / "pyproject.toml").read_bytes()
    pyproject = tomllib.loads(pyproject_text.decode("utf-8"))
    cfg = pyproject["tool"]["hatch"]["metadata"]["hooks"]["fancy-pypi-readme"]
    config = load_and_validate_config(cfg)

    version = pyproject["project"]["version"]
    return build_text(config.fragments, config.substitutions, "harness-eval", version)


class TestLongDescription:
    """Build the readme via hatch-fancy-pypi-readme and check for relative links."""

    def test_no_relative_links(self) -> None:
        """The long description must not contain relative Markdown links."""
        text = _render_readme()
        matches = _RELATIVE_LINK_RE.findall(text)
        assert not matches, (
            f"Long description still contains {len(matches)} relative link(s): {matches[:5]}"
        )

    def test_links_pinned_to_version(self) -> None:
        """Rewritten links must contain /blob/v<version>/ for the current version."""
        text = _render_readme()
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"(.+?)"', pyproject, re.MULTILINE)
        assert m, "Could not find version in pyproject.toml"
        version = m.group(1)
        tag = f"/blob/v{version}/"
        assert tag in text, f"Expected rewritten links to contain '{tag}', but it was not found"
