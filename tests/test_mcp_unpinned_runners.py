"""mcp/unpinned-package: launcher wrappers and the less common package runners.

A server started through ``cmd /c``, ``env`` or ``sh -c`` runs the same
package runner as one started directly, and ``pnpm dlx``, ``yarn dlx``,
``bun x``, ``npm exec``, ``uv tool run``, ``uv run --with`` and
``deno run npm:`` fetch a package just as ``npx`` and ``uvx`` do.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_eval.inspection.engine import lint_mcp_config

RULE_CONFIG = {"mcp/unpinned-package": "warning"}
SHA = "0123456789abcdef0123456789abcdef01234567"


def _specs(tmp_path: Path, command: str, args: list[str]) -> list[str]:
    """The package specs the rule reports for one server."""
    config = tmp_path / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"srv": {"command": command, "args": args}}}))
    result = lint_mcp_config(str(config), RULE_CONFIG)
    found = []
    for d in result.diagnostics:
        assert d.rule_id == "mcp/unpinned-package"
        assert "MCP server 'srv'" in d.message
        found.append(d.message.split("unpinned package '", 1)[1].split("'", 1)[0])
    return found


UNPINNED = [
    # launcher wrappers
    ("cmd", ["/c", "npx", "-y", "some-mcp-server"], ["some-mcp-server"]),
    ("CMD.EXE", ["/C", "npx", "some-mcp-server"], ["some-mcp-server"]),
    ("cmd", ["/d", "/s", "/c", "npx", "-y", "@scope/server"], ["@scope/server"]),
    ("env", ["FOO=1", "BAR=2", "npx", "-y", "some-mcp-server"], ["some-mcp-server"]),
    ("/usr/bin/env", ["-u", "NODE_OPTIONS", "uvx", "some-mcp"], ["some-mcp"]),
    ("sh", ["-c", "npx -y some-mcp-server"], ["some-mcp-server"]),
    ("bash", ["-lc", "source ~/.nvm/nvm.sh && npx -y some-mcp-server"], ["some-mcp-server"]),
    ("bash", ["-c", "cd server; exec uvx some-mcp --port 1"], ["some-mcp"]),
    ("sh", ["-c", "npx -y some-mcp-server | tee /tmp/mcp.log"], ["some-mcp-server"]),
    ("cmd", ["/c", "env", "X=1", "sh", "-c", "npx some-mcp-server"], ["some-mcp-server"]),
    # runners
    ("pnpm", ["dlx", "some-mcp-server"], ["some-mcp-server"]),
    ("pnpm", ["--silent", "dlx", "some-mcp-server@latest"], ["some-mcp-server@latest"]),
    ("yarn", ["dlx", "-q", "@scope/server"], ["@scope/server"]),
    ("bun", ["x", "some-mcp-server"], ["some-mcp-server"]),
    ("npm", ["exec", "--yes", "some-mcp-server"], ["some-mcp-server"]),
    ("npm", ["exec", "--yes", "--", "some-mcp-server", "--stdio"], ["some-mcp-server"]),
    ("npm", ["x", "--package=some-mcp-server", "--", "serve"], ["some-mcp-server"]),
    ("uv", ["tool", "run", "some-mcp"], ["some-mcp"]),
    ("uv", ["run", "--with", "mcp[cli]", "mcp", "run", "server.py"], ["mcp[cli]"]),
    ("uv", ["run", "--with=fastmcp", "fastmcp", "run", "server.py"], ["fastmcp"]),
    ("uv", ["run", "--with", "a==1.0.0,b,c>=2", "server.py"], ["b", "c>=2"]),
    ("uv", ["run", "--directory", "srv", "--with", "httpx", "server.py"], ["httpx"]),
    ("deno", ["run", "-A", "npm:some-mcp-server"], ["npm:some-mcp-server"]),
    ("deno", ["run", "--allow-net", "jsr:@scope/server"], ["jsr:@scope/server"]),
    # a git spec is pinned only by a full commit id
    ("npx", ["-y", "github:owner/repo"], ["github:owner/repo"]),
    ("npx", ["-y", "github:owner/repo#main"], ["github:owner/repo#main"]),
]

PINNED_OR_LOCAL = [
    ("cmd", ["/c", "npx", "-y", "some-mcp-server@1.2.3"]),
    ("cmd", ["/c", "node", "server.js"]),
    ("cmd", ["/c", "start.bat"]),
    ("env", ["FOO=1", "node", "server.js"]),
    ("env", ["FOO=1", "npx", "-y", "some-mcp-server@1.2.3"]),
    ("sh", ["-c", "cd server && npx -y some-mcp-server@1.2.3"]),
    ("sh", ["start-server.sh"]),
    ("bash", ["-c", "node dist/index.js"]),
    # a spec the shell computes cannot be judged
    ("sh", ["-c", "npx -y $MCP_PACKAGE"]),
    ("sh", ["-c", 'npx -y "some-mcp-server@${VERSION}"']),
    ("bash", ["-c", "npx -y 'unterminated"]),
    ("cmd", ["/c", "npx", "-y", "%MCP_PACKAGE%"]),
    ("pnpm", ["dlx", "some-mcp-server@1.2.3"]),
    ("pnpm", ["exec", "some-mcp-server"]),
    ("pnpm", ["run", "mcp"]),
    ("yarn", ["dlx", "@scope/server@2.0.1"]),
    ("yarn", ["run", "mcp"]),
    ("bun", ["x", "some-mcp-server@1.2.3"]),
    ("bun", ["run", "server.ts"]),
    ("npm", ["exec", "--yes", "some-mcp-server@1.2.3"]),
    ("npm", ["run", "start"]),
    ("uv", ["tool", "run", "some-mcp==1.4.0"]),
    ("uv", ["run", "server.py"]),
    ("uv", ["run", "--with", "mcp[cli]==1.2.3", "mcp", "run", "server.py"]),
    ("uv", ["run", "--with-editable", ".", "server.py"]),
    ("uv", ["run", "--with-requirements", "requirements.txt", "server.py"]),
    ("uv", ["run", "python", "-m", "server", "--with", "not-a-uv-option"]),
    ("deno", ["run", "-A", "npm:some-mcp-server@1.2.3"]),
    ("deno", ["run", "-A", "npm:@scope/server@1.2.3/cli"]),
    ("deno", ["run", "jsr:@scope/server@0.3.1"]),
    ("deno", ["run", "-A", "server.ts"]),
    ("npx", ["-y", f"github:owner/repo#{SHA}"]),
    ("npx", ["-y", f"git+https://github.com/owner/repo.git#{SHA}"]),
]


@pytest.mark.parametrize(("command", "args", "expected"), UNPINNED)
def test_unpinned_forms_are_reported(
    tmp_path: Path, command: str, args: list[str], expected: list[str]
) -> None:
    assert _specs(tmp_path, command, args) == expected


@pytest.mark.parametrize(("command", "args"), PINNED_OR_LOCAL)
def test_pinned_and_local_forms_are_not_reported(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    assert _specs(tmp_path, command, args) == []


def test_dlx_ignores_project_dependencies(tmp_path: Path) -> None:
    """npx and npm exec run an installed project dependency; dlx always downloads."""
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"some-mcp-server": "1.2.3"}})
    )
    assert _specs(tmp_path, "npx", ["some-mcp-server"]) == []
    assert _specs(tmp_path, "npm", ["exec", "some-mcp-server"]) == []
    assert _specs(tmp_path, "cmd", ["/c", "npx", "some-mcp-server"]) == []
    assert _specs(tmp_path, "pnpm", ["dlx", "some-mcp-server"]) == ["some-mcp-server"]
    assert _specs(tmp_path, "yarn", ["dlx", "some-mcp-server"]) == ["some-mcp-server"]
