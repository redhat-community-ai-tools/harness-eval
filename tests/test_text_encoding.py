"""Text I/O must not depend on the machine's locale.

On Windows the locale code page is usually cp1252, on Linux UTF-8. Code that
reads or writes text without naming an encoding therefore works on the machine
it was written on and garbles or rejects non-ASCII content elsewhere.
"""

from __future__ import annotations

import ast
import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from harness_eval.cli import _make_output_streams_unicode_safe

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "harness_eval"
FIXTURE = ROOT / "tests" / "fixtures" / "sample-setup-a"

BOX = "─"  # the rule harness-lint draws under "Legend:"


def _locale_dependent_calls(tree: ast.AST) -> list[int]:
    """Line numbers of ``read_text``/``write_text``/built-in ``open`` calls in text
    mode that pass no ``encoding``. Method calls named ``open`` are not checked:
    ``zipfile``, ``urllib`` and ``Path`` all have one and only the last takes text.
    """
    lines: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if any(k.arg == "encoding" for k in node.keywords):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in {"read_text", "write_text"}:
            # read_text(encoding) and write_text(data, encoding) also take it positionally
            if len(node.args) < (1 if func.attr == "read_text" else 2):
                lines.append(node.lineno)
        elif isinstance(func, ast.Name) and func.id == "open":
            mode = node.args[1] if len(node.args) > 1 else None
            for keyword in node.keywords:
                if keyword.arg == "mode":
                    mode = keyword.value
            binary = isinstance(mode, ast.Constant) and "b" in str(mode.value)
            if not binary:
                lines.append(node.lineno)
    return lines


def test_checker_flags_only_locale_dependent_calls() -> None:
    source = (
        "p.read_text()\n"
        "p.write_text(data)\n"
        "open(p)\n"
        "open(p, 'w')\n"
        "p.read_text(encoding='utf-8')\n"
        "p.write_text(data, encoding='utf-8')\n"
        "open(p, 'rb')\n"
        "open(p, mode='wb')\n"
        "open(p, encoding='utf-8')\n"
        "archive.open(member)\n"
    )
    assert _locale_dependent_calls(ast.parse(source)) == [1, 2, 3, 4]


def test_package_names_an_encoding_for_every_text_file() -> None:
    offenders: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        offenders += [
            f"{path.relative_to(ROOT).as_posix()}:{line}" for line in _locale_dependent_calls(tree)
        ]
    assert not offenders, (
        'These calls use the locale encoding; pass encoding="utf-8":\n  ' + "\n  ".join(offenders)
    )


def _stream(encoding: str, *, tty: bool = False) -> tuple[io.TextIOWrapper, io.BytesIO]:
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding=encoding)
    if tty:
        stream.isatty = lambda: True  # type: ignore[method-assign]
    return stream, raw


def _written(stream: io.TextIOWrapper, raw: io.BytesIO) -> bytes:
    stream.write(f"{BOX}ok")
    stream.flush()
    return raw.getvalue()


def test_redirected_stream_is_switched_to_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    out, out_raw = _stream("cp1252")
    err, err_raw = _stream("cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)

    _make_output_streams_unicode_safe()

    assert _written(out, out_raw) == f"{BOX}ok".encode()
    assert _written(err, err_raw) == f"{BOX}ok".encode()


def test_terminal_keeps_its_encoding_and_does_not_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    out, raw = _stream("cp1252", tty=True)
    monkeypatch.setattr(sys, "stdout", out)

    _make_output_streams_unicode_safe()

    assert out.encoding == "cp1252"
    assert _written(out, raw) == b"?ok"


def test_explicit_pythonioencoding_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONIOENCODING", "cp1252")
    out, raw = _stream("cp1252")
    monkeypatch.setattr(sys, "stdout", out)

    _make_output_streams_unicode_safe()

    assert out.encoding == "cp1252"
    assert _written(out, raw) == b"?ok"


def test_utf8_stream_is_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    out, raw = _stream("UTF-8", tty=True)
    monkeypatch.setattr(sys, "stdout", out)

    _make_output_streams_unicode_safe()

    assert out.errors == "strict"
    assert _written(out, raw) == f"{BOX}ok".encode()


def test_stream_without_reconfigure_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setattr(sys, "stderr", None)

    _make_output_streams_unicode_safe()  # must not raise


def _run_lint(env_overrides: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONIOENCODING"}
    env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "-c", "from harness_eval.cli import cli; cli()", "harness-lint"]
        + [str(FIXTURE)],
        capture_output=True,
        env=env,
    )


def test_report_survives_a_stdout_that_cannot_encode_it() -> None:
    """The terminal report draws a rule of box characters; cp1252 has none."""
    result = _run_lint({"PYTHONIOENCODING": "cp1252"})
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    assert b"UnicodeEncodeError" not in result.stderr
    assert b"Legend:" in result.stdout


def test_redirected_report_is_utf8() -> None:
    """With no encoding forced, a piped report is UTF-8 on every platform
    (the locale code page would be used on Windows otherwise)."""
    result = _run_lint({})
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    assert BOX in result.stdout.decode("utf-8")
