"""Build the README screenshots from a dashboard page.

Writes two compact images:
  assets/dashboard.png         header, key figures, and the first row of trend
                               charts (about half as tall as wide, so it stays
                               short on phones too)
  assets/dashboard-charts.png  the second row of trend charts and the two
                               quantum readiness charts

A band under the key figures states where the data comes from, so the image
stays honest when it is shared without the README caption.

Usage:
  python scripts/readme_screenshots.py PAGE.html "SOURCE NOTE" [--chrome PATH]

Example:
  python scripts/demo_site.py /tmp/demo
  python scripts/readme_screenshots.py /tmp/demo/site/synthetic-demo/index.html \\
      "Synthetic demonstration data, not observations of any network"
"""

from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH = 1280
ASSETS = Path(__file__).resolve().parent.parent / "assets"
FONTS = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
)


def _positions(page_path: Path, shot: Path, chrome: str | None) -> dict[str, float]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chrome) if chrome else p.chromium.launch()
        page = browser.new_page(viewport={"width": WIDTH, "height": 1000}, device_scale_factor=1)
        page.goto(page_path.resolve().as_uri())
        page.wait_for_load_state("load")

        def box(selector: str, text: str) -> dict[str, float]:
            found = page.locator(selector, has_text=text).first.bounding_box()
            if found is None:
                raise SystemExit(f"cannot find {selector} '{text}' on the page")
            return dict(found)

        def top(selector: str, text: str) -> float:
            return float(box(selector, text)["y"])

        def bottom(selector: str, text: str) -> float:
            found = box(selector, text)
            return float(found["y"] + found["height"])

        found = {
            "provenance": top("h2", "Provenance"),
            "trends": top("h2", "Trends"),
            "row1_end": bottom(".panel", "Signatures per"),
            "row2_start": top(".panel", "Nonce findings per year"),
            "row2_end": bottom(".panel", "Exposed unspent value by creation year"),
            "readiness": top("h2", "Quantum readiness"),
            "readiness_end": bottom(".panel", "New value that is exposed from the start"),
        }
        page.screenshot(path=str(shot), full_page=True)
        browser.close()
    return found


def _band(text: str, height: int = 44) -> Image.Image:
    band = Image.new("RGB", (WIDTH, height), (241, 245, 249))
    draw = ImageDraw.Draw(band)
    font: ImageFont.ImageFont | ImageFont.FreeTypeFont = ImageFont.load_default()
    for candidate in FONTS:
        if Path(candidate).is_file():
            font = ImageFont.truetype(candidate, 17)
            break
    draw.text((104, height // 2), text, fill=(71, 85, 105), font=font, anchor="lm")
    return band


def _save(image: Image.Image, path: Path) -> None:
    palette = image.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    palette.save(path, optimize=True)
    print(f"wrote {path} {image.size[0]}x{image.size[1]}, {path.stat().st_size:,} bytes")


def build(page: Path, note: str, chrome: str | None = None, out: Path = ASSETS) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        shot = Path(tmp) / "full.png"
        y = _positions(page, shot, chrome)
        full = Image.open(shot).convert("RGB")
    margin = 16
    figures = full.crop((0, 0, WIDTH, int(y["provenance"]) - 24))
    row1 = full.crop((0, int(y["trends"]) - 20, WIDTH, int(y["row1_end"]) + margin))
    main = _stack([figures, _band(note), row1])
    # Rows sit close together: a small top margin keeps the row above out.
    row2 = full.crop((0, int(y["row2_start"]) - 6, WIDTH, int(y["row2_end"]) + margin))
    readiness = full.crop((0, int(y["readiness"]) - 20, WIDTH, int(y["readiness_end"]) + margin))
    charts = _stack([row2, readiness])
    out.mkdir(parents=True, exist_ok=True)
    _save(main, out / "dashboard.png")
    _save(charts, out / "dashboard-charts.png")


def _stack(parts: list[Image.Image]) -> Image.Image:
    stacked = Image.new("RGB", (WIDTH, sum(p.height for p in parts)))
    offset = 0
    for part in parts:
        stacked.paste(part, (0, offset))
        offset += part.height
    return stacked


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("page", type=Path)
    parser.add_argument("note", help="where the data comes from, shown under the key figures")
    parser.add_argument("--chrome", help="path to a Chrome or Chromium binary")
    parser.add_argument("--out", type=Path, default=ASSETS)
    args = parser.parse_args()
    build(args.page, args.note, args.chrome, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
