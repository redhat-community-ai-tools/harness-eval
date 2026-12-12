"""Tests for utils/tokens module."""

from __future__ import annotations


class TestTokenCount:
    def test_token_count_accepts_special_token_text(self):
        from harness_eval.utils.tokens import count_tokens

        assert count_tokens("prefix <|endoftext|> suffix") > 0
