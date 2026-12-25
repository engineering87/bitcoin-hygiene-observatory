"""The documentation site: every document is published and every link resolves."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_docs  # noqa: E402


def test_every_document_is_a_page():
    published = set(build_docs.PAGES)
    for doc in sorted((ROOT / "docs").glob("*.md")):
        assert f"docs/{doc.name}" in published, f"{doc.name} is missing from the site"
    nav = (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    for page in build_docs.PAGES.values():
        assert re.search(rf":\s+{re.escape(page)}\s*$", nav, re.MULTILINE), f"{page} not in nav"


def test_pages_stage_without_broken_links(tmp_path):
    out = tmp_path / "src"
    assert build_docs.stage(out) == []
    assert (out / "assets" / "logo.svg").exists()
    index = (out / "index.md").read_text(encoding="utf-8")
    # Markdown links between documents become page links; HTML links get URLs.
    assert "](methodology.md)" in index or "(methodology.md#" in index
    assert 'href="ETHICS/"' in index and 'href="methodology/"' in index
    # Files that are not pages go to GitHub.
    assert f"{build_docs.REPOSITORY}/blob/main/LICENSE" in index
    assert "](docs/" not in index and 'href="docs/' not in index


def test_links_are_rewritten_for_the_page_they_are_on():
    rewrite = build_docs.rewrite_target
    assert rewrite("docs/rules.md", "../ETHICS.md") == "ETHICS.md"
    assert rewrite("docs/rules.md", "validation.md#coverage") == "validation.md#coverage"
    assert rewrite("docs/rules.md", "../ETHICS.md", html=True) == "../ETHICS/"
    assert rewrite("README.md", "README.md", html=True) == "./"
    assert rewrite("README.md", "assets/logo.svg", html=True) == "assets/logo.svg"
    assert rewrite("docs/rules.md", "../assets/logo.svg", html=True) == "../assets/logo.svg"
    assert rewrite("README.md", "src/bho/").endswith("/tree/main/src/bho")
    assert rewrite("README.md", "https://example.org/x.md") == "https://example.org/x.md"
    assert rewrite("README.md", "#quick-start") == "#quick-start"


@pytest.mark.parametrize("target", ["missing.md", "../../outside.md"])
def test_a_broken_link_is_reported(target):
    with pytest.raises(build_docs.BrokenLink):
        build_docs.rewrite_target("docs/rules.md", target)


def test_links_in_code_are_left_alone():
    text = "Run `cat missing.md` or:\n```\nsee [x](missing.md)\n```\n"
    assert build_docs.rewrite("README.md", text) == text


@pytest.mark.skipif(importlib.util.find_spec("material") is None, reason="needs .[docs]")
def test_site_builds_in_strict_mode(tmp_path):
    assert build_docs.main(["--site", str(tmp_path / "site")]) == 0
    site = tmp_path / "site"
    assert (site / "index.html").exists() and (site / "rules" / "index.html").exists()
    # No third-party fonts: the site makes no request outside GitHub Pages.
    assert "fonts.googleapis.com" not in (site / "index.html").read_text(encoding="utf-8")
