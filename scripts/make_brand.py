#!/usr/bin/env python3
"""Draw the PHISHLENS brand: lens mark, favicons and a social card.

Every shape is authored here as explicit geometry (circles, lines, arcs).
No generative model, stock art or traced bitmap is involved. The SVG mark in
docs/assets/logo.svg uses the same coordinates.

Run: python3 scripts/make_brand.py
"""

from __future__ import annotations

import math
import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
OUT = os.path.join(ROOT, "docs", "assets")

INK = (10, 9, 8)
INK_2 = (20, 18, 15)
LINE = (38, 34, 28)
TEXT = (236, 231, 222)
MUTED = (160, 154, 141)
AMBER = (217, 164, 65)
AMBER_DIM = (122, 90, 34)
AMBER_SOFT = (240, 204, 134)
RED = (224, 101, 74)

FONT_DIR = "/usr/share/fonts/truetype/dejavu"


def font(name: str, size: int) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(os.path.join(FONT_DIR, name), size)
    except OSError:
        return ImageFont.load_default()


def gradient(size: int) -> Image.Image:
    grid = 96
    small = Image.new("RGB", (grid, grid))
    pixel = small.load()
    for y in range(grid):
        for x in range(grid):
            t = (x + y) / (2 * (grid - 1))
            pixel[x, y] = tuple(
                round(a + (b - a) * t) for a, b in zip((12, 11, 9), (25, 21, 16))
            )
    return small.resize((size, size), Image.BICUBIC)


def render_icon(px: int) -> Image.Image:
    k = 2
    size = px * k
    s = size / 512.0

    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, size - 1, size - 1), radius=round(112 * s), fill=255
    )
    image.paste(gradient(size), (0, 0), mask)
    draw = ImageDraw.Draw(image)

    def ellipse(cx: float, cy: float, r: float, **kwargs) -> None:
        draw.ellipse(
            ((cx - r) * s, (cy - r) * s, (cx + r) * s, (cy + r) * s), **kwargs
        )

    def line(x1: float, y1: float, x2: float, y2: float, width: int, fill) -> None:
        draw.line(
            (x1 * s, y1 * s, x2 * s, y2 * s), fill=fill, width=max(1, round(width * s))
        )

    # Outer lens ring
    ellipse(256, 256, 186, outline=AMBER, width=max(1, round(22 * s)))
    # Inner ring
    ellipse(256, 256, 126, outline=AMBER_DIM, width=max(1, round(13 * s)))
    # Cardinal ticks
    for cx, cy, dx, dy in ((256, 34, 0, 24), (256, 454, 0, 24), (34, 256, 24, 0), (454, 256, 24, 0)):
        line(cx, cy, cx + dx, cy + dy, 10, AMBER)
    # Glint arc (sampled quarter circle)
    points = []
    for step in range(19):
        angle = math.radians(220 + step * (50 / 18))
        points.append((256 + 118 * math.cos(angle), 256 + 118 * math.sin(angle)))
    draw.line(
        [(x * s, y * s) for x, y in points],
        fill=AMBER_SOFT,
        width=max(1, round(10 * s)),
        joint="curve",
    )
    # Cross hair
    line(128, 384, 384, 128, 5, LINE)
    # Iris and pupil
    ellipse(256, 256, 58, fill=AMBER)
    ellipse(256, 256, 24, fill=INK)
    # Highlight
    ellipse(243, 241, 7, fill=(247, 230, 191))

    return image.resize((px, px), Image.LANCZOS)


def tracked(draw: ImageDraw.ImageDraw, xy, text: str, typeface, fill, spacing: int) -> None:
    x, y = xy
    for character in text:
        draw.text((x, y), character, font=typeface, fill=fill)
        x += draw.textlength(character, font=typeface) + spacing


def render_og(width: int = 1200, height: int = 630) -> Image.Image:
    card = Image.new("RGB", (width, height), INK)

    # Amber glow in the corner, computed on a small grid.
    gw, gh = width // 4, height // 4
    glow = Image.new("L", (gw, gh), 0)
    gpix = glow.load()
    gcx, gcy, gr = gw * 0.86, -gh * 0.05, gw * 0.62
    for y in range(gh):
        for x in range(gw):
            distance = (((x - gcx) ** 2 + (y - gcy) ** 2) ** 0.5) / gr
            if distance < 1.0:
                gpix[x, y] = round(64 * (1.0 - distance) ** 2)
    glow = glow.resize((width, height), Image.BICUBIC)
    card.paste(Image.new("RGB", (width, height), (56, 42, 16)), (0, 0), glow)

    draw = ImageDraw.Draw(card)
    draw.rounded_rectangle((56, 48, width - 56, height - 48), radius=24, outline=LINE, width=2)

    icon = render_icon(148).convert("RGBA")
    card.paste(icon, (92, 92), icon)

    draw.text((270, 92), "PHISHLENS", font=font("DejaVuSerif-Bold.ttf", 62), fill=TEXT)
    tracked(draw, (274, 166), "ONIONVULN-AI / APT-6", font("DejaVuSansMono.ttf", 20), AMBER, 3)

    draw.text(
        (92, 286),
        "Read a link the way a machine does.",
        font=font("DejaVuSerif-Bold.ttf", 48),
        fill=TEXT,
    )
    draw.text(
        (94, 350),
        "Decompose a URL, decode lookalike hosts, explain every signal.",
        font=font("DejaVuSans.ttf", 24),
        fill=MUTED,
    )

    chips = ["scheme abuse", "homoglyphs", "typosquats", "no uploads"]
    x = 94
    for label in chips:
        face = font("DejaVuSansMono.ttf", 19)
        text_width = draw.textlength(label, font=face)
        draw.rounded_rectangle(
            (x, 420, x + text_width + 36, 472), radius=26, fill=(16, 14, 11), outline=LINE
        )
        draw.text((x + 18, 433), label, font=face, fill=(198, 191, 178))
        x += text_width + 36 + 18

    draw.line((92, 522, width - 92, 522), fill=LINE, width=2)
    draw.text(
        (92, 546), "apt-6.github.io/phishlens", font=font("DejaVuSansMono.ttf", 22), fill=AMBER
    )
    draw.text(
        (width - 340, 546),
        "runs entirely in your browser",
        font=font("DejaVuSans.ttf", 19),
        fill=MUTED,
    )
    return card


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    master = render_icon(1024)
    for name, size in (
        ("icon-512.png", 512),
        ("icon-192.png", 192),
        ("apple-touch-icon.png", 180),
        ("favicon-32.png", 32),
    ):
        master.resize((size, size), Image.LANCZOS).save(os.path.join(OUT, name), optimize=True)
        print("wrote", os.path.join(OUT, name))
    render_og().save(os.path.join(OUT, "og.png"), optimize=True)
    print("wrote", os.path.join(OUT, "og.png"))


if __name__ == "__main__":
    main()
