"""Crisp proportional sans-serif 8x16 bitmap font generator (1,520 B glyphs + 95 B advance widths)
plus X11 evdev keycode -> ASCII lookup tables (256 B).
"""

from __future__ import annotations
import os

SANS_FONT_PATHS = [
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]


def build_font8x16_with_adv() -> tuple[bytes, bytes]:
    """Rasterize a clean proportional sans-serif 8x16 1-bit bitmap table + per-char advance widths.

    Layout:
      - bitmap: 95 * 16 = 1,520 bytes (ASCII 32..126), MSB (bit 7) = x=0, LSB = x=7
      - adv:    95 bytes, proportional advance width in pixels at 8px base size (3..8 px)
    """
    from PIL import Image, ImageDraw, ImageFont

    font_path = next((fp for fp in SANS_FONT_PATHS if os.path.exists(fp)), None)
    if font_path is None:
        raise FileNotFoundError("No sans-serif TTF found to rasterize bitmap table")

    font = ImageFont.truetype(font_path, 14)
    out = bytearray()
    adv = bytearray()

    for code in range(32, 127):
        ch = chr(code)
        if ch == " ":
            out.extend(b"\x00" * 16)
            adv.append(4)
            continue

        # Render into 14x16 canvas, find tight ink bounds, crop/fit cleanly into 8x16!
        canvas = Image.new("L", (14, 16), 0)
        draw = ImageDraw.Draw(canvas)
        draw.text((1, 0), ch, fill=255, font=font)

        min_x, max_x = 14, -1
        for y in range(16):
            for x in range(14):
                if canvas.getpixel((x, y)) >= 76:
                    if x < min_x:
                        min_x = x
                    if x > max_x:
                        max_x = x

        if max_x < min_x:
            out.extend(b"\x00" * 16)
            adv.append(4)
            continue

        ink_w = max_x - min_x + 1
        # If wider than 8px (e.g. 'W', 'M', '@'), horizontally scale down cleanly to 8px
        if ink_w > 8:
            cropped = canvas.crop((min_x, 0, max_x + 1, 16)).resize((8, 16), Image.Resampling.BILINEAR)
            for y in range(16):
                row_bits = 0
                for x in range(8):
                    if cropped.getpixel((x, y)) >= 72:
                        row_bits |= 1 << (7 - x)
                out.append(row_bits)
            adv.append(8)
        else:
            # Left-align glyph at x=0 with clean 1px right sidebearing!
            shift = min_x
            for y in range(16):
                row_bits = 0
                for x in range(8):
                    sx = x + shift
                    if sx < 14 and canvas.getpixel((sx, y)) >= 76:
                        row_bits |= 1 << (7 - x)
                out.append(row_bits)
            # Advance = ink_w + 1 (clamped to 3..8 px)
            w = min(8, max(3, ink_w + 1))
            adv.append(w)

    assert len(out) == 95 * 16
    assert len(adv) == 95
    return bytes(out), bytes(adv)


def build_font8x16() -> bytes:
    """Backward-compatible wrapper returning just the 1,520-byte glyph bitmap."""
    return build_font8x16_with_adv()[0]


def build_x11_keymaps() -> tuple[bytes, bytes]:
    """Return (unshifted[128], shifted[128]) X11 evdev keycode -> ASCII tables."""
    normal = bytearray(128)
    shifted = bytearray(128)

    pairs = [
        (10, "1", "!"), (11, "2", "@"), (12, "3", "#"), (13, "4", "$"),
        (14, "5", "%"), (15, "6", "^"), (16, "7", "&"), (17, "8", "*"),
        (18, "9", "("), (19, "0", ")"), (20, "-", "_"), (21, "=", "+"),
        (24, "q", "Q"), (25, "w", "W"), (26, "e", "E"), (27, "r", "R"),
        (28, "t", "T"), (29, "y", "Y"), (30, "u", "U"), (31, "i", "I"),
        (32, "o", "O"), (33, "p", "P"), (34, "[", "{"), (35, "]", "}"),
        (38, "a", "A"), (39, "s", "S"), (40, "d", "D"), (41, "f", "F"),
        (42, "g", "G"), (43, "h", "H"), (44, "j", "J"), (45, "k", "K"),
        (46, "l", "L"), (47, ";", ":"), (48, "'", '"'), (49, "`", "~"),
        (51, "\\", "|"), (52, "z", "Z"), (53, "x", "X"), (54, "c", "C"),
        (55, "v", "V"), (56, "b", "B"), (57, "n", "N"), (58, "m", "M"),
        (59, ",", "<"), (60, ".", ">"), (61, "/", "?"), (65, " ", " "),
    ]
    for kc, lo, hi in pairs:
        normal[kc] = ord(lo)
        shifted[kc] = ord(hi)
    return bytes(normal), bytes(shifted)
