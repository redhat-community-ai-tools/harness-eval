"""Tests for mcp/cross-assistant-divergence rule."""

from __future__ import annotations


class TestNormalisation:
    def test_divergence_ignores_implied_transport_type(self):
        from harness_eval.inspection.rules.mcp.cross_assistant_divergence import _normalise

        a = {"command": "npx", "args": ["-y", "x"]}
        b = {"type": "stdio", "command": "npx", "args": ["-y", "x"]}
        assert _normalise(a) == _normalise(b)
        c = {"url": "https://h/mcp"}
        d = {"type": "http", "url": "https://h/mcp"}
        assert _normalise(c) == _normalise(d)
        assert _normalise({"type": "sse", "url": "https://h/mcp"}) == _normalise(d)
