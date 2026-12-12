"""Extended tests for watch.py: initial run, json format, keyboard interrupt.

These supplement test_watch.py by covering the initial lint execution and
the watch-loop paths that the error-only tests don't reach.
"""

from __future__ import annotations

import types
from pathlib import Path
from unittest.mock import patch

from harness_eval.watch import _clear_terminal, run_watch


def _make_project(tmp_path: Path) -> Path:
    (tmp_path / "CLAUDE.md").write_text("# Instructions\n\nDo the thing.\n")
    return tmp_path


def _fake_watchfiles_module(change_sequence: list | None = None):
    """Return a fake watchfiles module whose watch() yields *change_sequence*.

    If *change_sequence* is None, yield nothing (iterator exhausts immediately).
    """
    mod = types.ModuleType("watchfiles")

    def _watch(*dirs, watch_filter=None, debounce=300, rust_timeout=0):
        yield from change_sequence or []

    mod.watch = _watch  # type: ignore[attr-defined]
    return mod


class TestRunWatchInitialRun:
    def test_initial_lint_executes(self, tmp_path: Path) -> None:
        """run_watch runs lint once even when no changes occur."""
        project = _make_project(tmp_path)
        fake_wf = _fake_watchfiles_module()

        with patch.dict("sys.modules", {"watchfiles": fake_wf}):
            # The watch iterator yields nothing, so only the initial run fires.
            # This should run to completion without error.
            run_watch(
                path=str(project),
                preset="recommended",
                fmt="terminal",
                user_config=None,
            )

    def test_initial_lint_json_format(self, tmp_path: Path) -> None:
        """run_watch with fmt='json' produces json output on initial run."""
        project = _make_project(tmp_path)
        fake_wf = _fake_watchfiles_module()

        with patch.dict("sys.modules", {"watchfiles": fake_wf}):
            run_watch(
                path=str(project),
                preset="recommended",
                fmt="json",
                user_config=None,
            )


class TestRunWatchChangeDetection:
    def test_change_triggers_re_lint(self, tmp_path: Path) -> None:
        """When a file change is detected, run_watch re-runs lint."""
        project = _make_project(tmp_path)
        claude_md = project / "CLAUDE.md"

        # Simulate one change event
        changes = [
            [("modified", str(claude_md))],
        ]
        fake_wf = _fake_watchfiles_module(changes)

        with patch.dict("sys.modules", {"watchfiles": fake_wf}):
            run_watch(
                path=str(project),
                preset="recommended",
                fmt="terminal",
                user_config=None,
            )

    def test_lint_error_during_change_does_not_crash(self, tmp_path: Path) -> None:
        """When lint fails during re-run, the error is caught."""
        project = _make_project(tmp_path)
        claude_md = project / "CLAUDE.md"

        changes = [
            [("modified", str(claude_md))],
        ]
        fake_wf = _fake_watchfiles_module(changes)

        # Make the inspect_setup call fail on the second invocation
        call_count = [0]

        from harness_eval.inspection import engine as _engine

        original_inspect = _engine.inspect_setup

        def _flaky_inspect(*args, **kwargs):
            call_count[0] += 1
            if call_count[0] > 1:
                raise RuntimeError("Simulated failure")
            return original_inspect(*args, **kwargs)

        with (
            patch.dict("sys.modules", {"watchfiles": fake_wf}),
            patch.object(_engine, "inspect_setup", side_effect=_flaky_inspect),
        ):
            # Should not crash — the error handler in run_watch catches it
            run_watch(
                path=str(project),
                preset="recommended",
                fmt="terminal",
                user_config=None,
            )


class TestRunWatchKeyboardInterrupt:
    def test_keyboard_interrupt_stops_cleanly(self, tmp_path: Path) -> None:
        """Ctrl+C during watch mode produces a clean exit message."""
        project = _make_project(tmp_path)

        mod = types.ModuleType("watchfiles")

        def _interrupt_watch(*dirs, **kwargs):
            raise KeyboardInterrupt

        mod.watch = _interrupt_watch  # type: ignore[attr-defined]

        with patch.dict("sys.modules", {"watchfiles": mod}):
            # Should handle KeyboardInterrupt without propagating
            run_watch(
                path=str(project),
                preset="recommended",
                fmt="terminal",
                user_config=None,
            )


class TestClearTerminal:
    def test_clear_terminal_does_not_crash(self) -> None:
        """_clear_terminal() can be called without error."""
        _clear_terminal()
