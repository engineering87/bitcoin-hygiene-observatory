"""Capture PNG screenshots of a dashboard page built by ``bho site``.

Usage:
  python scripts/screenshot.py PAGE.html OUT.png [--width 1280] [--height 1500]
                               [--full-page] [--chrome PATH] [--check]

With --check the page must also load without script errors, show no
double-escaped HTML entities, and contain every dashboard section.

Needs Playwright (pip install playwright, then playwright install chromium),
or a local Chrome passed with --chrome. The page is opened from disk and has
no external resources, so no network access is needed.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

SECTIONS = ("Provenance", "Trends", "Quantum exposure", "Rules", "Practice rates", "Downloads")
ESCAPED = re.compile(r"&(?:amp|lt|gt|quot|#x?[0-9a-fA-F]+);")


def capture(
    page_path: Path,
    out: Path,
    width: int = 1280,
    height: int = 1500,
    full_page: bool = False,
    chrome: str | None = None,
) -> list[str]:
    """Write the screenshot and return problems found on the page."""
    from playwright.sync_api import sync_playwright

    problems: list[str] = []
    out.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chrome) if chrome else p.chromium.launch()
        page = browser.new_page(viewport={"width": width, "height": height}, device_scale_factor=1)
        page.on("pageerror", lambda exc: problems.append(f"script error: {exc}"))
        page.on(
            "console",
            lambda msg: (
                problems.append(f"console {msg.type}: {msg.text}") if msg.type == "error" else None
            ),
        )
        page.goto(page_path.resolve().as_uri())
        page.wait_for_load_state("load")
        text = page.inner_text("body")
        for match in sorted(set(ESCAPED.findall(text))):
            problems.append(f"double-escaped entity shown on the page: {match}")
        headings = set(page.locator("h2").all_inner_texts())
        for section in SECTIONS:
            if section not in headings:
                problems.append(f"missing section: {section}")
        if page.locator("svg").count() == 0:
            problems.append("no charts rendered")
        page.screenshot(path=str(out), full_page=full_page)
        browser.close()
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("page", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--width", type=int, default=1280)
    parser.add_argument("--height", type=int, default=1500)
    parser.add_argument("--full-page", action="store_true")
    parser.add_argument("--chrome", help="path to a Chrome or Chromium binary")
    parser.add_argument("--check", action="store_true", help="fail on page problems")
    args = parser.parse_args()
    problems = capture(args.page, args.out, args.width, args.height, args.full_page, args.chrome)
    print(f"wrote {args.out}")
    for problem in problems:
        print(f"  - {problem}")
    return 1 if args.check and problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
