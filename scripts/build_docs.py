"""Build the documentation site from the Markdown files of the repository.

The documents stay where they are, readable on GitHub: README.md, docs/*.md,
and the policy files in the root. This script copies them into one flat
folder, rewrites the links between them for the site, sends links to other
files of the repository (source code, licenses, result bundles) to GitHub,
and fails on any link to a file that does not exist. Then, with --site, it
runs MkDocs in strict mode, which also fails on broken links and missing
pages.

    python scripts/build_docs.py --site _site/docs     # needs pip install ".[docs]"
    python scripts/build_docs.py --stage build/docs-src  # only copy and rewrite
"""

from __future__ import annotations

import argparse
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/engineering87/bitcoin-hygiene-observatory"
BRANCH = "main"

# Repository path -> page name on the site.
PAGES = {
    "README.md": "index.md",
    "docs/methodology.md": "methodology.md",
    "docs/rules.md": "rules.md",
    "docs/quantum-analysis.md": "quantum-analysis.md",
    "docs/validation.md": "validation.md",
    "docs/report-schema.md": "report-schema.md",
    "docs/sample-report.md": "sample-report.md",
    "docs/mainnet-runbook.md": "mainnet-runbook.md",
    "ETHICS.md": "ETHICS.md",
    "DISCLAIMER.md": "DISCLAIMER.md",
    "SECURITY.md": "SECURITY.md",
    "CONTRIBUTING.md": "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md": "CODE_OF_CONDUCT.md",
    "CHANGELOG.md": "CHANGELOG.md",
}

# Markdown links and the HTML attributes that hold paths.
_MD_LINK = re.compile(r"(\]\()([^)\s]+)(\))")
_HTML_ATTR = re.compile(r"""(\b(?:href|src|srcset)=")([^"]+)(")""")
_EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|//|#)", re.IGNORECASE)


class BrokenLink(Exception):
    pass


def rewrite_target(source: str, target: str, html: bool = False) -> str:
    """Map a link target written in the repository file SOURCE to the site.

    MkDocs turns Markdown links to pages into page URLs, but leaves raw HTML
    alone, so HTML links get the final URL: page/ with directory URLs, and a
    ../ in front for every page but the index, which is the only one at the
    root.
    """
    if _EXTERNAL.match(target):
        return target
    path, _, anchor = target.partition("#")
    anchor = f"#{anchor}" if anchor else ""
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
    if resolved.startswith("../") or resolved == "..":
        raise BrokenLink(f"{source}: {target} points outside the repository")
    up = "../" if html and PAGES.get(source) != "index.md" else ""
    if resolved in PAGES:
        page = PAGES[resolved]
        if not html:
            return page + anchor
        url = "./" if page == "index.md" else page.removesuffix(".md") + "/"
        return up + url + anchor
    on_disk = ROOT / resolved
    if not on_disk.exists():
        raise BrokenLink(f"{source}: {target} does not exist")
    if resolved.startswith("assets/"):
        return up + resolved + anchor
    kind = "tree" if on_disk.is_dir() else "blob"
    return f"{REPOSITORY}/{kind}/{BRANCH}/{resolved}{anchor}"


def rewrite(source: str, text: str) -> str:
    def markdown(match: re.Match[str]) -> str:
        return match[1] + rewrite_target(source, match[2]) + match[3]

    def html(match: re.Match[str]) -> str:
        return match[1] + rewrite_target(source, match[2], html=True) + match[3]

    # Code blocks and inline code are left alone: they show commands, not links.
    parts = re.split(r"(```.*?```|`[^`\n]+`)", text, flags=re.DOTALL)
    for i in range(0, len(parts), 2):
        parts[i] = _HTML_ATTR.sub(html, _MD_LINK.sub(markdown, parts[i]))
    return "".join(parts)


def stage(out: Path) -> list[str]:
    """Copy the pages and assets into OUT with links rewritten; return errors."""
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    errors: list[str] = []
    for source, page in PAGES.items():
        text = (ROOT / source).read_text(encoding="utf-8")
        try:
            text = rewrite(source, text)
        except BrokenLink as error:
            errors.append(str(error))
        (out / page).write_text(text, encoding="utf-8")
    shutil.copytree(ROOT / "assets", out / "assets")
    (out / "stylesheets").mkdir()
    shutil.copy(ROOT / "docs" / "site.css", out / "stylesheets" / "site.css")
    return errors


def build_site(staged: Path, site: Path) -> None:
    config = (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    config = re.sub(r"(?m)^docs_dir:.*$", f"docs_dir: {staged.resolve().as_posix()}", config)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "mkdocs.yml"
        path.write_text(config, encoding="utf-8")
        subprocess.run(
            [sys.executable, "-m", "mkdocs", "build", "--strict", "--quiet",
             "-f", str(path), "-d", str(site.resolve())],
            check=True,
        )  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stage", type=Path, help="folder for the rewritten pages")
    parser.add_argument("--site", type=Path, help="build the site with MkDocs into this folder")
    args = parser.parse_args(argv)
    if args.stage is None and args.site is None:
        parser.error("give --stage, --site, or both")
    with tempfile.TemporaryDirectory() as tmp:
        staged = args.stage or Path(tmp) / "docs-src"
        errors = stage(staged)
        if errors:
            print("broken links:", *errors, sep="\n  ", file=sys.stderr)
            return 1
        if args.site is not None:
            build_site(staged, args.site)
            print(f"documentation site written to {args.site}")
        else:
            print(f"pages written to {staged}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
