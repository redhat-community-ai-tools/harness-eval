"""Tests for utils/llm module."""

from __future__ import annotations


class TestReviewModelDisplay:
    """Bug #6: review terminal output showed CLI arg instead of effective model."""

    def test_effective_model_shown(self) -> None:
        from harness_eval.utils.llm import GeminiClient

        client = GeminiClient(model="gemini-2.0-flash")
        assert client.model == "gemini-2.0-flash"
        assert client.model != "default"
