"""CLI entry point for harness-eval."""

from __future__ import annotations

import codecs
import os
import sys
from typing import Any

import click

from harness_eval.core.types import ScanLimitExceeded


def _is_utf8(encoding: str | None) -> bool:
    try:
        return codecs.lookup(encoding or "").name == "utf-8"
    except LookupError:
        return False


def _make_output_streams_unicode_safe() -> None:
    """Keep a report from dying on a character the output stream cannot encode.

    Reports contain box-drawing characters, check marks and text quoted from the
    scanned files. When stdout is redirected, Python encodes it with the locale
    code page (cp1252 on most Windows machines), which has none of those, and the
    command ended in a ``UnicodeEncodeError`` traceback instead of a report.

    A redirected stream is switched to UTF-8, the encoding ``--output`` writes.
    Where the encoding was chosen by someone else (a terminal, or the user through
    ``PYTHONIOENCODING``) it is kept and an unencodable character becomes ``?``.
    Streams that are already UTF-8 are left alone.
    """
    chosen_by_user = bool(os.environ.get("PYTHONIOENCODING"))
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None or _is_utf8(getattr(stream, "encoding", None)):
            continue
        try:
            if chosen_by_user or stream.isatty():
                reconfigure(errors="replace")
            else:
                reconfigure(encoding="utf-8")
        except (OSError, ValueError):  # closed or otherwise unusable stream
            continue


class _HarnessGroup(click.Group):
    """Click group that reports scan-limit violations as clean CLI errors.

    Every command that discovers a setup can hit ``ScanLimitExceeded``; handling
    it here means no command prints a traceback for an oversized setup.
    """

    def main(self, *args: Any, **kwargs: Any) -> Any:
        _make_output_streams_unicode_safe()
        return super().main(*args, **kwargs)

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except ScanLimitExceeded as err:
            raise click.ClickException(
                f"{err}. Raise the limit with --max-file-bytes, --max-total-bytes, "
                "--max-files, or --max-depth."
            ) from err


cli = _HarnessGroup(name="harness-eval", help="Evaluate AI agent setups.")
click.version_option(package_name="harness-eval")(cli)

from harness_eval.cli import autonomy as _autonomy  # noqa: E402, F401
from harness_eval.cli import baseline as _baseline  # noqa: E402, F401
from harness_eval.cli import doctor as _doctor  # noqa: E402, F401
from harness_eval.cli import gate as _gate  # noqa: E402, F401
from harness_eval.cli import lint as _lint  # noqa: E402, F401
from harness_eval.cli import review as _review  # noqa: E402, F401
from harness_eval.cli import rules as _rules  # noqa: E402, F401
from harness_eval.cli import schema as _schema  # noqa: E402, F401
from harness_eval.cli import security as _security  # noqa: E402, F401
