"""Tests for mcp/unpinned-package rule."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.core.setup import discover_setup
from harness_eval.inspection.engine import inspect_setup, lint_mcp_config


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestDockerPullPolicy:
    def test_docker_pull_policy_value_is_not_the_image(self, tmp_path: Path) -> None:
        p = tmp_path / ".mcp.json"
        p.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "s": {
                            "command": "docker",
                            "args": [
                                "run",
                                "--rm",
                                "-i",
                                "--pull",
                                "missing",
                                "ghcr.io/x/y@sha256:" + "a" * 64,
                            ],
                        }
                    }
                }
            )
        )
        result = lint_mcp_config(str(p), {"mcp/unpinned-package": "warning"})
        assert _diags(result, "mcp/unpinned-package") == []


class TestLocalRunners:
    def test_npx_local_runner_and_no_install_are_not_unpinned(self):
        from harness_eval.inspection.rules.mcp.unpinned_package import _LOCAL_RUNNERS

        assert {"tsx", "node"} <= _LOCAL_RUNNERS


class TestUnpinnedPackageCalibration:
    def _mcp(self, tmp_path, servers):
        p = tmp_path / ".mcp.json"
        p.write_text(json.dumps({"mcpServers": servers}))
        return str(p)

    def test_uvx_flag_values_are_not_the_package(self, tmp_path):
        path = self._mcp(
            tmp_path,
            {
                "t": {
                    "command": "uvx",
                    "args": ["--python", ">=3.11,<3.14", "talkthrough-mcp[diarization,url]==0.4.1"],
                }
            },
        )
        assert (
            _diags(lint_mcp_config(path, {"mcp/unpinned-package": "error"}), "mcp/unpinned-package")
            == []
        )
        path = self._mcp(
            tmp_path, {"t": {"command": "uvx", "args": ["--python", "3.12", "some-server"]}}
        )
        assert (
            len(
                _diags(
                    lint_mcp_config(path, {"mcp/unpinned-package": "error"}), "mcp/unpinned-package"
                )
            )
            == 1
        )

    def test_disabled_server_is_skipped(self, tmp_path):
        path = self._mcp(
            tmp_path,
            {
                "slack": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-slack"],
                    "disabled": True,
                }
            },
        )
        assert (
            _diags(lint_mcp_config(path, {"mcp/unpinned-package": "error"}), "mcp/unpinned-package")
            == []
        )

    def test_npx_of_a_declared_dependency_is_local(self, tmp_path):
        (tmp_path / "package.json").write_text(json.dumps({"devDependencies": {"nx": "22.7.5"}}))
        self._mcp(
            tmp_path,
            {
                "nx-mcp": {"command": "npx", "args": ["nx", "mcp"]},
                "other": {"command": "npx", "args": ["-y", "shadcn@latest", "mcp"]},
            },
        )
        setup = discover_setup("t", str(tmp_path))
        msgs = [
            d.message
            for r in inspect_setup(setup, {"mcp/unpinned-package": "error"})
            for d in _diags(r, "mcp/unpinned-package")
        ]
        assert len(msgs) == 1 and "shadcn" in msgs[0]
