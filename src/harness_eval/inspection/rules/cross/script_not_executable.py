"""Flag a script that a hook command or an MCP server executes directly when
the operating system will refuse to run it.

Two facts are checked, both for a script the shell runs by its path
(``./hooks/guard.sh``), not one handed to an interpreter (``bash guard.sh``):

- git records the file without the executable bit (mode 100644). Every clone
  on Linux and macOS gets a file the shell answers with "permission denied".
  The mode is read from ``.git/index``, so the answer does not depend on the
  machine that runs the scan or on how the tree was unpacked. Outside a
  checkout this check is silent.
- the interpreter line ends in a carriage return (``#!/bin/bash\\r``). The
  kernel then looks for an interpreter named ``/bin/bash\\r`` and fails with
  "bad interpreter". Not checked on Windows, where a checkout may convert line
  endings that are correct in the repository.
"""

from __future__ import annotations

import os
from pathlib import Path

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules._git import git_view_for
from harness_eval.inspection.rules.cross._local_refs import local_script_refs
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)
from harness_eval.utils.git_index import MODE_FILE


def _crlf_interpreter_line(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return False
    if not head.startswith(b"#!"):
        return False
    first, newline, _ = head.partition(b"\n")
    return bool(newline) and first.endswith(b"\r")


class CrossScriptNotExecutable:
    meta = RuleMeta(
        id="cross/script-not-executable",
        tier="provisional",
        effect="block",
        scope="FILE_FS",
        default_severity=Severity.ERROR,
        fixable=False,
        description=(
            "Flag a script a hook command or MCP server executes directly when git records"
            " it without the executable bit, or its interpreter line ends in a carriage"
            " return"
        ),
        category=RuleCategory.STRUCTURAL,
        messages={
            "not_executable": (
                "'{{path}}' is executed directly, but git records it without the"
                " executable bit (mode 100644). On Linux and macOS the command fails"
                " with 'permission denied'."
            ),
            "crlf_interpreter_line": (
                "'{{path}}' is executed directly, but its interpreter line ends in a"
                " carriage return (CRLF line endings). The command fails with 'bad"
                " interpreter'."
            ),
        },
        target_type=(ComponentType.HOOKS, ComponentType.MCP_CONFIG),
        default_suggestion=(
            "Run `git update-index --chmod=+x <path>` (or `chmod +x` and commit), save the"
            " script with LF line endings, or pass the script to its interpreter"
            " (`bash <path>`)."
        ),
    )

    def create(self, context: RuleContext) -> None:
        config_file, refs = local_script_refs(context)
        for ref in refs:
            if not ref.direct or ref.guarded or not ref.path.is_file():
                continue
            view = git_view_for(ref.path, context.scan_state)
            if view is not None and view.mode_of(ref.path) == MODE_FILE:
                context.report(
                    ReportDescriptor(
                        message_id="not_executable",
                        data={"path": ref.text},
                        location=Location(file=config_file),
                    )
                )
            if os.name != "nt" and _crlf_interpreter_line(ref.path):
                context.report(
                    ReportDescriptor(
                        message_id="crlf_interpreter_line",
                        data={"path": ref.text},
                        location=Location(file=config_file),
                    )
                )
