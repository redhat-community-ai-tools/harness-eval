"""One parsed git index per checkout and scan, shared through ``scan_state``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from harness_eval.utils.git_index import GitView, find_worktree, load_view

_STATE_KEY = "git_views"


def git_view_for(path: Path, state: dict[str, Any]) -> GitView | None:
    """The index of the checkout that holds *path* (a submodule has its own),
    or None when *path* is not in a checkout or the index cannot be read."""
    found = find_worktree(path)
    if found is None:
        return None
    cache: dict[str, GitView | None] = state.setdefault(_STATE_KEY, {})
    key = str(found[0])
    if key not in cache:
        cache[key] = load_view(found[0])
    return cache[key]
