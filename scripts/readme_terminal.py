"""Build the README terminal image from a real bho session on the synthetic chain.

The session runs the command line tool itself (``bho.cli.main``) against the
synthetic chain of ``scripts/demo_site.py``, so every line in the image is
output the tool produced. Only the node is replaced by the in-process fake.
The window title says that the chain is synthetic.

Writes assets/terminal.svg (the source) and assets/terminal.png (rendered at
twice the size with rsvg-convert or cairosvg, so it looks the same everywhere).

Usage: python scripts/readme_terminal.py [--out DIR]
"""

from __future__ import annotations

import argparse
import contextlib
import html
import io
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import demo_site  # noqa: E402

from bho import cli  # noqa: E402

COLUMNS = 100
REPORT_PATTERN = r"extracted \||Keys reused|Exposed"
REPORT_MATCHES = 4
REPORT_FILTER = f'grep -m {REPORT_MATCHES} -E "{REPORT_PATTERN}"'

# GitHub dark palette, so the image sits naturally on github.com.
BG, BAR, BORDER = "#161b22", "#21262d", "#30363d"
FG, MUTED, WHITE = "#c9d1d9", "#8b949e", "#ffffff"
GREEN, AMBER = "#3fb950", "#F2A33A"
FONT = "DejaVu Sans Mono, Menlo, Consolas, monospace"


def _run(argv: list[str]) -> list[str]:
    """Run one bho command and return what it printed, stderr and stdout in order."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        code = cli.main(argv)
    if code != 0:
        raise SystemExit(f"bho {' '.join(argv)} exited with {code}:\n{buffer.getvalue()}")
    return buffer.getvalue().splitlines()


def session(workdir: Path) -> list[tuple[str, str]]:
    """Run the session and return (kind, text) lines; kind is cmd, out, or gap."""
    node = demo_site.demo_node()
    original = cli._node
    cli._node = lambda args: node  # type: ignore[assignment]
    try:
        db = workdir / "census.sqlite"
        lines: list[tuple[str, str]] = []

        def command(shown: str, argv: list[str]) -> list[str]:
            if lines:
                lines.append(("gap", ""))
            lines.append(("cmd", shown))
            return _run(argv)

        scan = ["scan", "--db", str(db), "--min-confirmations", "1", "--progress-every", "36"]
        out = command("bho scan --db census.sqlite --min-confirmations 1 --progress-every 36", scan)
        lines += [("out", line.replace(str(db), "census.sqlite")) for line in out]
        out = command("bho verify --db census.sqlite", ["verify", "--db", str(db)])
        lines += [("out", line) for line in out]
        out = command(
            f"bho report --db census.sqlite | {REPORT_FILTER}", ["report", "--db", str(db)]
        )
        picked = [line for line in out if re.search(REPORT_PATTERN, line)][:REPORT_MATCHES]
        lines += [("out", line) for line in picked]
        return lines
    finally:
        cli._node = original  # type: ignore[assignment]


def _styled(kind: str, text: str) -> str:
    escaped = html.escape(text)
    if kind == "cmd":
        return f'<tspan fill="{WHITE}" font-weight="bold">{escaped}</tspan>'
    for tag, color in (("[PASS]", GREEN), ("[INFO]", MUTED), ("[SKIP]", MUTED)):
        if escaped.startswith(tag):
            return f'<tspan fill="{color}">{tag}</tspan>{escaped[len(tag) :]}'
    if escaped.startswith("overall: "):
        return f'overall: <tspan fill="{GREEN}">{escaped[9:]}</tspan>'
    if text.startswith("| ") and text.count("|") == 3:
        _, label, value, _ = text.split("|")
        return f'|{html.escape(label)}|<tspan fill="{AMBER}">{html.escape(value)}</tspan>|'
    return escaped


def render_svg(lines: list[tuple[str, str]]) -> str:
    rows: list[tuple[str, str, bool]] = []
    for kind, text in lines:
        if kind == "gap":
            rows.append((kind, "", False))
            continue
        shown = f"$ {text}" if kind == "cmd" else text
        for i, part in enumerate(textwrap.wrap(shown, COLUMNS, break_on_hyphens=False) or [""]):
            rows.append((kind, part, i == 0))
    char_w, line_h, pad, top = 8.43, 21, 22, 50
    gaps = sum(1 for k, _, _ in rows if k == "gap")
    width = int(pad * 2 + COLUMNS * char_w)
    height = int(top + line_h * (len(rows) - gaps) + line_h * 0.45 * gaps + 10)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="Terminal session: bho scan, '
        f'verify, and report on a synthetic chain">',
        f'<rect x=".5" y=".5" width="{width - 1}" height="{height - 1}" rx="10" fill="{BG}" '
        f'stroke="{BORDER}"/>',
        f'<path d="M1 11 A10 10 0 0 1 11 1 H{width - 11} A10 10 0 0 1 {width - 1} 11 V30 H1 Z" '
        f'fill="{BAR}"/>',
    ]
    for i, color in enumerate(("#ff5f57", "#febc2e", "#28c840")):
        out.append(f'<circle cx="{18 + i * 18}" cy="16" r="5.5" fill="{color}"/>')
    out.append(
        f'<text x="{width / 2}" y="21" text-anchor="middle" font-family="DejaVu Sans, '
        f'Helvetica, Arial, sans-serif" font-size="12" fill="{MUTED}">bho on a synthetic '
        f"chain, not observations of any network</text>"
    )
    y = float(top)
    for kind, text, first in rows:
        if kind == "gap":
            y += line_h * 0.45
            continue
        body = _styled(kind, text[2:] if kind == "cmd" and first else text)
        if kind == "cmd" and first:
            body = f'<tspan fill="{GREEN}">$ </tspan>{body}'
        out.append(
            f'<text x="{pad}" y="{y:.1f}" font-family="{FONT}" font-size="14" '
            f'fill="{FG}" xml:space="preserve">{body}</text>'
        )
        y += line_h
    out.append("</svg>")
    return "\n".join(out) + "\n"


def render_png(svg: Path, png: Path) -> None:
    if shutil.which("rsvg-convert"):
        subprocess.run(["rsvg-convert", "-z", "2", str(svg), "-o", str(png)], check=True)
        return
    try:
        import cairosvg  # type: ignore[import-not-found]
    except ImportError as exc:
        raise SystemExit("install rsvg-convert (librsvg) or cairosvg to render the PNG") from exc
    cairosvg.svg2png(url=str(svg), write_to=str(png), scale=2)


def shrink_png(png: Path) -> None:
    """Reduce to a 128 colour palette: the image has a few flat colours plus text edges."""
    try:
        from PIL import Image
    except ImportError:
        return
    with Image.open(png) as image:
        small = image.convert("RGB").quantize(colors=128, method=Image.Quantize.FASTOCTREE)
    small.save(png, optimize=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "assets")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        lines = session(Path(tmp))
    args.out.mkdir(parents=True, exist_ok=True)
    svg = args.out / "terminal.svg"
    svg.write_text(render_svg(lines), encoding="utf-8")
    render_png(svg, args.out / "terminal.png")
    shrink_png(args.out / "terminal.png")
    print(f"wrote {svg} and {args.out / 'terminal.png'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
