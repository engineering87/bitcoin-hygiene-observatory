"""Draw the README animation that explains what bho does, as an animated GIF.

Three steps loop in about nine seconds: blocks come from your own node,
every input is decoded under the lens of the logo, each signature and key
goes through the checks, and only counts and rates reach the report. The
animation shows no figures, so it cannot be mistaken for results.

Every frame is drawn with cairo and the frames are deterministic, so the
file only changes when this script does.

Usage:
  pip install cairocffi pillow
  python scripts/readme_animation.py [--out assets/how-it-works.gif]

It also writes a still of the last step next to the GIF (``.png``), which the
README shows instead of the animation when the reader asks for reduced motion.

Fonts: Inter, with DejaVu Sans Mono for command names; cairo falls back to
the system sans serif when Inter is missing.
"""

from __future__ import annotations

import argparse
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

W, H = 960, 390
SHIFT = -30  # the layout below was drawn on a taller canvas
FPS = 20  # GIF delays are whole hundredths of a second: 50 ms is exact
SECONDS = 9.0
FRAMES = int(FPS * SECONDS)

# The palette of the logo: navy ground, ice text, amber lens handle, sky curve.
NAVY = (0x0E, 0x1A, 0x2B)
PANEL = (0x15, 0x25, 0x3A)
RULE = (0x24, 0x38, 0x52)
ICE = (0xE8, 0xEE, 0xF5)
SLATE = (0x8F, 0xA3, 0xB8)
SKY = (0x5F, 0xB3, 0xF6)
AMBER = (0xF2, 0xA3, 0x3A)

SANS = "Inter"
MONO = "DejaVu Sans Mono"

# Layout.
BLOCK_X, BLOCK_Y0, BLOCK_SIZE, BLOCK_GAP = 96, 74, 54, 16
LENS_X, LENS_Y, LENS_R = 404, 178, 76
ROW_X, ROW_W = 560, 196
ROWS_Y = (100, 152, 204, 256)
CHECKS = ("Repeated nonce", "Weak or invalid key", "Unsafe sighash", "Public key exposed")
CARD_X, CARD_Y, CARD_W, CARD_H = 792, 82, 132, 196
REPORT_SHARE = (0.18, 0.42, 0.3, 0.86)  # relative bar lengths, not data
STEPS = (
    "Read every block from your node",
    "Check every signature and key",
    "Publish counts and rates, never keys",
)
STEP_START = (0.0, 3.0, 6.0)
FADE_START = 8.55
STILL_AT = 7.6  # every part drawn, before the fade
# Inputs alternate between the three things bho reads from them.
KINDS = (SKY, ICE, SLATE)


def rgb(c: tuple[int, int, int], alpha: float = 1.0) -> tuple[float, float, float, float]:
    return (c[0] / 255, c[1] / 255, c[2] / 255, alpha)


def ease(t: float) -> float:
    t = min(max(t, 0.0), 1.0)
    return t * t * (3 - 2 * t)


def ramp(t: float, start: float, length: float) -> float:
    return ease((t - start) / length)


def bezier(p0, p1, p2, t):
    u = 1 - t
    return (
        u * u * p0[0] + 2 * u * t * p1[0] + t * t * p2[0],
        u * u * p0[1] + 2 * u * t * p1[1] + t * t * p2[1],
    )


def rounded(ctx, x, y, w, h, r):
    ctx.new_sub_path()
    ctx.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    ctx.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    ctx.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    ctx.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    ctx.close_path()


def text(ctx, s, x, y, size, color, font=SANS, weight=0, align="left", alpha=1.0):
    import cairocffi as cairo

    ctx.select_font_face(
        font,
        cairo.FONT_SLANT_NORMAL,
        cairo.FONT_WEIGHT_BOLD if weight else cairo.FONT_WEIGHT_NORMAL,
    )
    ctx.set_font_size(size)
    advance = ctx.text_extents(s)[4]
    if align == "center":
        x -= advance / 2
    elif align == "right":
        x -= advance
    ctx.set_source_rgba(*rgb(color, alpha))
    ctx.move_to(x, y)
    ctx.show_text(s)


def block_pos(i):
    return BLOCK_X, BLOCK_Y0 + i * (BLOCK_SIZE + BLOCK_GAP)


def draw_node(ctx, t, fade):
    # Three blocks of the chain arrive from the top; the newest one feeds the lens.
    for i in range(3):
        appear = ramp(t, 0.15 * i, 0.5)
        if appear <= 0:
            continue
        x, y = block_pos(2 - i)
        y -= (1 - appear) * 24
        alpha = appear * fade
        rounded(ctx, x, y, BLOCK_SIZE, BLOCK_SIZE, 9)
        ctx.set_source_rgba(*rgb(PANEL, alpha))
        ctx.fill_preserve()
        active = i == 2 and t > 0.8
        ctx.set_source_rgba(*rgb(AMBER if active else RULE, alpha))
        ctx.set_line_width(2)
        ctx.stroke()
        # Rows of transactions inside the block.
        for k in range(3):
            ctx.set_source_rgba(*rgb(SLATE if not active else ICE, 0.55 * alpha))
            rounded(ctx, x + 11, y + 13 + k * 11, BLOCK_SIZE - 22 - (k % 2) * 10, 5, 2.5)
            ctx.fill()
        if i < 2:
            # The link to the next block.
            ctx.set_source_rgba(*rgb(RULE, alpha))
            ctx.set_line_width(2)
            ctx.move_to(x + BLOCK_SIZE / 2, y - BLOCK_GAP + 2)
            ctx.line_to(x + BLOCK_SIZE / 2, y - 2)
            ctx.stroke()
    a = ramp(t, 0.3, 0.6) * fade
    text(
        ctx,
        "Your Bitcoin Core node",
        BLOCK_X + BLOCK_SIZE / 2,
        310,
        15,
        ICE,
        align="center",
        alpha=a,
    )
    text(
        ctx,
        "getblock, verbosity 3",
        BLOCK_X + BLOCK_SIZE / 2,
        330,
        12,
        SLATE,
        MONO,
        align="center",
        alpha=a,
    )


def draw_lens(ctx, t, fade, glow):
    a = ramp(t, 0.4, 0.6) * fade
    # The secp256k1 curve y^2 = x^3 + 7, as in the logo.
    ctx.save()
    ctx.arc(LENS_X, LENS_Y, LENS_R - 4, 0, 2 * math.pi)
    ctx.clip()
    ctx.set_source_rgba(*rgb(PANEL, a))
    ctx.paint()
    scale = 15.0
    for sign in (1, -1):
        first = True
        xv = -1.913
        while xv <= 4.2:
            yv = math.sqrt(max(xv**3 + 7, 0.0)) * sign
            px, py = LENS_X - 18 + xv * scale, LENS_Y - yv * scale
            if first:
                ctx.move_to(px, py)
                first = False
            else:
                ctx.line_to(px, py)
            xv += 0.02
        ctx.set_source_rgba(*rgb(SKY, (0.55 + 0.45 * glow) * a))
        ctx.set_line_width(3)
        ctx.stroke()
    ctx.restore()
    # Ring and handle.
    ctx.set_source_rgba(*rgb(ICE, a))
    ctx.set_line_width(6)
    ctx.arc(LENS_X, LENS_Y, LENS_R, 0, 2 * math.pi)
    ctx.stroke()
    ctx.set_source_rgba(*rgb(AMBER, a))
    ctx.set_line_width(11)
    ctx.set_line_cap(1)  # round
    d = LENS_R / math.sqrt(2)
    ctx.move_to(LENS_X + d + 4, LENS_Y + d + 4)
    ctx.line_to(LENS_X + d + 34, LENS_Y + d + 34)
    ctx.stroke()
    ctx.set_line_cap(0)
    text(ctx, "Every input decoded", LENS_X, 310, 15, ICE, align="center", alpha=a)
    text(ctx, "signature, key, script", LENS_X, 330, 12, SLATE, MONO, align="center", alpha=a)


def draw_checks(ctx, t, fade, fill):
    a = ramp(t, 2.8, 0.6) * fade
    if a <= 0:
        return
    for i, (label, y) in enumerate(zip(CHECKS, ROWS_Y, strict=True)):
        rounded(ctx, ROW_X, y - 20, ROW_W, 40, 8)
        ctx.set_source_rgba(*rgb(PANEL, a))
        ctx.fill()
        text(ctx, label, ROW_X + 30, y + 5, 14, ICE, alpha=a)
        # The marker lights up while inputs pass through the check.
        lit = min(1.0, fill[i] * 6)
        ctx.set_source_rgba(*rgb(AMBER if i in (0, 1) else SKY, a * (0.35 + 0.65 * lit)))
        ctx.arc(ROW_X + 15, y, 5, 0, 2 * math.pi)
        ctx.fill()
    text(ctx, "Documented rules", ROW_X + ROW_W / 2, 310, 15, ICE, align="center", alpha=a)
    text(
        ctx,
        "nonces, keys, sighash, exposure",
        ROW_X + ROW_W / 2,
        330,
        12,
        SLATE,
        MONO,
        align="center",
        alpha=a,
    )


def draw_report(ctx, t, fade):
    a = ramp(t, 5.8, 0.6) * fade
    if a <= 0:
        return
    rounded(ctx, CARD_X, CARD_Y, CARD_W, CARD_H, 10)
    ctx.set_source_rgba(*rgb(ICE, a))
    ctx.fill()
    text(ctx, "Report", CARD_X + 16, CARD_Y + 30, 15, NAVY, weight=1, alpha=a)
    grow = ramp(t, 6.2, 1.8)
    for i, share in enumerate(REPORT_SHARE):
        y = CARD_Y + 50 + i * 30
        ctx.set_source_rgba(*rgb(SLATE, 0.35 * a))
        rounded(ctx, CARD_X + 16, y, CARD_W - 32, 12, 6)
        ctx.fill()
        ctx.set_source_rgba(*rgb(AMBER if i in (0, 1) else SKY, a))
        width = max(12.0, (CARD_W - 32) * share * grow)
        rounded(ctx, CARD_X + 16, y, width, 12, 6)
        ctx.fill()
    # Lines of a table: rates per year.
    for k in range(3):
        ctx.set_source_rgba(*rgb(SLATE, 0.6 * a))
        rounded(ctx, CARD_X + 16, CARD_Y + 166 + k * 9, (CARD_W - 32) * (0.9 - 0.25 * k), 3, 1.5)
        ctx.fill()
    text(ctx, "Counts and rates", CARD_X + CARD_W / 2, 310, 15, ICE, align="center", alpha=a)
    text(
        ctx,
        "no keys, no addresses",
        CARD_X + CARD_W / 2,
        330,
        12,
        SLATE,
        MONO,
        align="center",
        alpha=a,
    )


def draw_steps(ctx, t, fade):
    y = 384
    ctx.set_source_rgba(*rgb(RULE, fade))
    ctx.rectangle(40, y - 28, W - 80, 1)
    ctx.fill()
    current = max(i for i, s in enumerate(STEP_START) if t >= s)
    width = (W - 80) / 3
    for i, label in enumerate(STEPS):
        cx = 40 + width * i
        active = i == current
        color = ICE if active else SLATE
        alpha = fade * (1.0 if active else 0.75)
        ctx.set_source_rgba(*rgb(AMBER if active else RULE, fade))
        ctx.arc(cx + 11, y - 5, 11, 0, 2 * math.pi)
        ctx.fill()
        text(
            ctx,
            str(i + 1),
            cx + 11,
            y,
            13,
            NAVY if active else SLATE,
            weight=1,
            align="center",
            alpha=fade,
        )
        text(ctx, label, cx + 30, y, 14, color, alpha=alpha)


# Particles ------------------------------------------------------------------

SEG1 = (
    (BLOCK_X + BLOCK_SIZE + 4, BLOCK_Y0 + BLOCK_SIZE / 2),
    (LENS_X - 150, BLOCK_Y0 + 10),
    (LENS_X - LENS_R - 6, LENS_Y),
)
# Travel time, time between particles, and start of each stream, in frames.
TRAVEL1, EVERY1, START1 = round(1.05 * FPS), round(0.14 * FPS), round(0.8 * FPS)
TRAVEL2, EVERY2, START2 = round(0.95 * FPS), round(0.14 * FPS), round(3.0 * FPS)
TRAVEL3, EVERY3, START3 = round(0.8 * FPS), round(0.2 * FPS), round(6.0 * FPS)


def seg2(row):
    end = (ROW_X - 2, ROWS_Y[row])
    start = (LENS_X + LENS_R + 6, LENS_Y)
    return start, ((start[0] + end[0]) / 2, (LENS_Y + ROWS_Y[row]) / 2), end


def seg3(row):
    start = (ROW_X + ROW_W + 2, ROWS_Y[row])
    end = (CARD_X - 2, CARD_Y + 56 + row * 30)
    return start, ((start[0] + end[0]) / 2, (start[1] + end[1]) / 2), end


def row_of(n):
    # Most inputs carry an exposure and a key check; findings are rare.
    return (3, 1, 2, 3, 1, 3, 0, 3, 1, 2)[n % 10]


def particles(frame):
    """(x, y, color, radius) of every particle in flight, and per row the share filled."""
    out = []
    fill = [0.0, 0.0, 0.0, 0.0]
    for n, f0 in enumerate(range(START1, FRAMES, EVERY1)):
        u = (frame - f0) / TRAVEL1
        if 0 <= u <= 1:
            x, y = bezier(*SEG1, ease(u))
            out.append((x, y, KINDS[n % 3], 4.0))
    for n, f0 in enumerate(range(START2, FRAMES, EVERY2)):
        row = row_of(n)
        u = (frame - f0) / TRAVEL2
        if 0 <= u <= 1:
            x, y = bezier(*seg2(row), ease(u))
            finding = row in (0, 1) and n % 4 == 0
            out.append((x, y, AMBER if finding else KINDS[n % 3], 4.0))
        if u > 1:
            fill[row] += 0.01
    for n, f0 in enumerate(range(START3, FRAMES, EVERY3)):
        row = (3, 1, 2, 0)[n % 4]
        u = (frame - f0) / TRAVEL3
        if 0 <= u <= 1:
            x, y = bezier(*seg3(row), ease(u))
            out.append((x, y, AMBER if row in (0, 1) else SKY, 3.0))
    return out, fill


def frame_image(frame):
    import cairocffi as cairo

    t = frame / FPS
    fade = 1.0 - ramp(t, FADE_START, SECONDS - FADE_START - 0.05)
    surface = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H)
    ctx = cairo.Context(surface)
    ctx.set_antialias(cairo.ANTIALIAS_BEST)
    ctx.set_source_rgb(*rgb(NAVY)[:3])
    ctx.paint()
    ctx.translate(0, SHIFT)
    flying, fill = particles(frame)
    glow = 0.0
    for x, y, _, _ in flying:
        if math.hypot(x - LENS_X, y - LENS_Y) < LENS_R + 20:
            glow = 1.0
    draw_node(ctx, t, fade)
    draw_lens(ctx, t, fade, glow)
    draw_checks(ctx, t, fade, fill)
    draw_report(ctx, t, fade)
    for x, y, color, r in flying:
        ctx.set_source_rgba(*rgb(color, fade))
        ctx.arc(x, y, r, 0, 2 * math.pi)
        ctx.fill()
    draw_steps(ctx, t, fade)
    surface.flush()
    return surface


def build(out: Path) -> int:
    from PIL import Image

    frames = []
    for f in range(FRAMES):
        surface = frame_image(f)
        data = bytes(surface.get_data())
        img = Image.frombuffer("RGBA", (W, H), data, "raw", "BGRA", 0, 1).convert("RGB")
        frames.append(img)
    # One shared palette keeps colors steady from frame to frame.
    sheet = Image.new("RGB", (W, H * 4))
    for k, f in enumerate((FRAMES // 5, FRAMES // 2, int(FRAMES * 0.8), FRAMES - 10)):
        sheet.paste(frames[f], (0, H * k))
    palette = sheet.quantize(colors=96, method=Image.Quantize.MEDIANCUT)
    quantized = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    out.parent.mkdir(parents=True, exist_ok=True)
    quantized[0].save(
        out,
        save_all=True,
        append_images=quantized[1:],
        duration=round(1000 / FPS),
        loop=0,
        optimize=False,
        disposal=1,
    )
    return out.stat().st_size


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(ROOT / "assets" / "how-it-works.gif"))
    parser.add_argument(
        "--still-at", type=float, default=STILL_AT, help="second of the still (%(default)s)"
    )
    args = parser.parse_args()
    out = Path(args.out)
    size = build(out)
    still = out.with_suffix(".png")
    frame_image(round(args.still_at * FPS)).write_to_png(str(still))
    print(f"wrote {out}: {FRAMES} frames, {size:,} bytes, and {still.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
