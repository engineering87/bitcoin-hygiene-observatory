"""Build the README screenshots from a dashboard page.

Writes two compact images:
  assets/dashboard.png         header, key figures, and the four trend charts
                               (the provenance table is left out)
  assets/dashboard-quantum.png the two quantum readiness charts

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

        def top(selector: str, text: str) -> float:
            box = page.locator(selector, has_text=text).first.bounding_box()
            if box is None:
                raise SystemExit(f"cannot find {selector} '{text}' on the page")
            return float(box["y"])

        found = {
            "provenance": top("h2", "Provenance"),
            "trends": top("h2", "Trends"),
            "exposure": top("h2", "Quantum exposure"),
            "readiness": top("h2", "Quantum readiness"),
            "concentration": top("h3", "Concentration of exposed value"),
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
    figures = full.crop((0, 0, WIDTH, int(y["provenance"]) - 24))
    trends = full.crop((0, int(y["trends"]) - 20, WIDTH, int(y["exposure"]) - 24))
    band = _band(note)
    main = Image.new("RGB", (WIDTH, figures.height + band.height + trends.height))
    main.paste(figures, (0, 0))
    main.paste(band, (0, figures.height))
    main.paste(trends, (0, figures.height + band.height))
    quantum = full.crop((0, int(y["readiness"]) - 20, WIDTH, int(y["concentration"]) - 20))
    out.mkdir(parents=True, exist_ok=True)
    _save(main, out / "dashboard.png")
    _save(quantum, out / "dashboard-quantum.png")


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
