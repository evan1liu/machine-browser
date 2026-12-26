"""Crisp 8x16 bitmap font generator (95 printable ASCII glyphs 32..126 -> 1,520 bytes .rodata)
plus X11 evdev keycode -> ASCII lookup tables (256 bytes .rodata).
"""

from __future__ import annotations
import os

FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
]


def build_font8x16() -> bytes:
    """Rasterize a razor-sharp 8x16 1-bit monochrome bitmap table for ASCII 32..126.

    Layout: glyph for ASCII c (32 <= c <= 126) is 16 bytes at offset (c - 32) * 16.
    Each byte is 1 scanline (row 0 = top, row 15 = bottom), MSB (bit 7) = x=0, LSB (bit 0) = x=7.
    Total size: 95 * 16 = 1,520 bytes in `.rodata` (zero runtime font dependencies!).
    """
    from PIL import Image, ImageDraw, ImageFont

    font_path = next((fp for fp in FONT_PATHS if os.path.exists(fp)), None)
    if font_path is None:
        raise FileNotFoundError("No monospace TTF found to rasterize 8x16 bitmap table")

    font = ImageFont.truetype(font_path, 12)
    out = bytearray()

    for code in range(32, 127):
        ch = chr(code)
        img = Image.new("L", (8, 16), 0)
        draw = ImageDraw.Draw(img)
        # Render at (0, 0) with 12px so ascenders, underscores '_' and descenders g/q/y/p fit cleanly inside 8x16!
        draw.text((0, 0), ch, fill=255, font=font)
        # Crisp threshold so stems are 1-2px wide and never muddy
        for y in range(16):
            row_bits = 0
            for x in range(8):
                if img.getpixel((x, y)) >= 92:
                    row_bits |= 1 << (7 - x)
            out.append(row_bits)

    assert len(out) == 95 * 16
    return bytes(out)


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


if __name__ == "__main__":
    data = build_font8x16()
    print(f"Generated 8x16 bitmap font: {len(data)} bytes")
    for ch in "Ag0/a&:H":
        off = (ord(ch) - 32) * 16
        print(f"--- '{ch}' ---")
        for r in range(16):
            b = data[off + r]
            print("".join("#" if (b & (1 << (7 - c))) else "." for c in range(8)))
