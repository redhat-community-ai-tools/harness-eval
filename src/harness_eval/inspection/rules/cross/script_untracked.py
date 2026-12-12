"""Flag a script that a committed hooks file or MCP configuration runs, when
the script is on disk but git does not track it.

The existence rules look at the working tree, so a script its author never
added (or one a ``.gitignore`` hides) passes them. Everyone who clones the
repository gets the configuration without the script, and the hook or server
fails for them.

The index is read from ``.git/index`` directly; git is never run. The rule is
silent when the scan target is not in a checkout, when the configuration file
itself is not tracked (work that is not committed yet), and for a script the
command tests for first (``[ -x ./local.sh ] && ./local.sh``).
"""

from __future__ import annotations

from pathlib import Path

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules._git import git_view_for
from harness_eval.inspection.rules.cross._local_refs import local_script_refs, on_disk_spelling
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)


class CrossScriptUntracked:
    meta = RuleMeta(
        id="cross/script-untracked",
        tier="provisional",
        effect="block",
        scope="FILE_FS",
        default_severity=Severity.ERROR,
        fixable=False,
        description=(
            "Flag a script that a committed hooks file or MCP configuration runs when the"
            " script exists on disk but is not tracked by git"
        ),
        category=RuleCategory.STRUCTURAL,
        messages={
            "untracked": (
                "'{{path}}' exists here but git does not track it. A clone of this"
                " repository gets this configuration without the script, and the"
                " command fails there."
            ),
        },
        target_type=(ComponentType.HOOKS, ComponentType.MCP_CONFIG),
        default_suggestion=(
            "Add the script to git (check that a .gitignore rule does not hide it), or"
            " remove the reference."
        ),
    )

    def create(self, context: RuleContext) -> None:
        config_file, refs = local_script_refs(context)
        if not refs:
            return
        state = context.scan_state
        config_view = git_view_for(Path(config_file), state)
        if config_view is None or not config_view.mode_of(Path(config_file)):
            return  # no checkout, or the configuration itself is not committed yet
        for ref in refs:
            if ref.guarded or not ref.path.is_file():
                continue
            view = git_view_for(ref.path, state)
            if view is None:
                continue
            rel = view.relative(ref.path)
            if rel is None or not rel.isascii():
                continue  # git may store a non-ASCII name in another normal form
            if on_disk_spelling(view.root, ref.path) is not None:
                continue  # the reference and the file differ in letter case
            if view.modes.get(rel, 0) == 0:
                context.report(
                    ReportDescriptor(
                        message_id="untracked",
                        data={"path": ref.text},
                        location=Location(file=config_file),
                    )
                )
