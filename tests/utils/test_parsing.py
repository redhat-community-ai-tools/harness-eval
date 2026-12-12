"""Tests for utils/parsing module."""

from __future__ import annotations


class TestFrontmatterParsing:
    def test_bom_before_frontmatter_is_ignored(self):
        from harness_eval.utils.parsing import parse_frontmatter, parse_frontmatter_rich

        text = "﻿---\nname: x\ndescription: y\n---\nbody\n"
        fm, body = parse_frontmatter(text)
        assert fm == {"name": "x", "description": "y"}
        assert body.strip() == "body"
        assert parse_frontmatter_rich(text).frontmatter == {"name": "x", "description": "y"}
