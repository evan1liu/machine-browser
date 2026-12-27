"""TrueType quadratic-Bezier vector outline font packer + legacy 8x16 bitmap helper + X11 keymaps.

Extracts pure mathematical quadratic-Bezier vector contours directly from a system sans-serif
TrueType font (`LiberationSans-Regular.ttf` / `DejaVuSans.ttf` / `FreeSans.ttf`) for all 95
printable ASCII glyphs (32..126), quantized to 64 units/em and planar-DEFLATE packed into ~2.5 KB!
"""

from __future__ import annotations
import os
import struct
import zlib

SANS_FONT_PATHS = [
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]


def build_vector_font(quant: int = 64, on_tol: float = 1.1, quad_tol: float = 1.5) -> tuple[bytes, bytes, bytes]:
    """Extract TrueType quadratic-Bezier vector outlines for ASCII 32..126.

    Returns:
      (raw_blob, deflated_blob, adv_q_95)
      where `raw_blob` is planar-split for tight DEFLATE compression:
        [u16 total_cont][u16 total_pts][adv_q: 95 B][n_cont: 95 B]
        [c_lens: total_cont B][dx: total_pts B][dy: total_pts B][on_bits: (total_pts+7)//8 B]
    """
    font_path = next((fp for fp in SANS_FONT_PATHS if os.path.exists(fp)), None)
    if font_path is None:
        raise FileNotFoundError("No sans-serif TTF found to extract vector outlines")

    data = open(font_path, "rb").read()
    num_tables = struct.unpack_from(">H", data, 4)[0]
    tables = {
        struct.unpack_from(">4s", data, 12 + i * 16)[0].decode("latin1"): struct.unpack_from(">II", data, 20 + i * 16)
        for i in range(num_tables)
    }

    h_off, _ = tables["head"]
    loc_fmt = struct.unpack_from(">h", data, h_off + 50)[0]
    c_off, _ = tables["cmap"]
    n_sub = struct.unpack_from(">H", data, c_off + 2)[0]
    f4_off = None
    for i in range(n_sub):
        _, _, sub_off = struct.unpack_from(">HHI", data, c_off + 4 + i * 8)
        if struct.unpack_from(">H", data, c_off + sub_off)[0] == 4:
            f4_off = c_off + sub_off
            break
    if f4_off is None:
        raise ValueError(f"TTF {font_path} missing cmap format 4")

    seg_cnt = struct.unpack_from(">H", data, f4_off + 6)[0] // 2
    end_codes = struct.unpack_from(f">{seg_cnt}H", data, f4_off + 14)
    start_codes = struct.unpack_from(f">{seg_cnt}H", data, f4_off + 16 + 2 * seg_cnt)
    id_deltas = struct.unpack_from(f">{seg_cnt}h", data, f4_off + 16 + 4 * seg_cnt)
    id_ro_pos = f4_off + 16 + 6 * seg_cnt
    id_ros = struct.unpack_from(f">{seg_cnt}H", data, id_ro_pos)

    def char_to_gid(ch: int) -> int:
        for i in range(seg_cnt):
            if start_codes[i] <= ch <= end_codes[i]:
                if id_ros[i] == 0:
                    return (ch + id_deltas[i]) & 0xFFFF
                pos = id_ro_pos + 2 * i + id_ros[i] + 2 * (ch - start_codes[i])
                g = struct.unpack_from(">H", data, pos)[0]
                return (g + id_deltas[i]) & 0xFFFF if g else 0
        return 0

    l_off, _ = tables["loca"]
    g_off, _ = tables["glyf"]
    hm_off, _ = tables["hmtx"]
    hhea_off, _ = tables["hhea"]
    ascender = struct.unpack_from(">h", data, hhea_off + 4)[0]
    descender = struct.unpack_from(">h", data, hhea_off + 6)[0]
    num_hm = struct.unpack_from(">H", data, hhea_off + 34)[0]
    em_h = ascender - descender

    advs = bytearray()
    n_conts = bytearray()
    c_lens = bytearray()
    dxs = bytearray()
    dys = bytearray()
    ons = bytearray()
    bit_acc = 0
    bit_cnt = 0

    for ch in range(32, 127):
        gid = char_to_gid(ch)
        if loc_fmt == 0:
            a, b = struct.unpack_from(">HH", data, l_off + gid * 2)
            a *= 2
            b *= 2
        else:
            a, b = struct.unpack_from(">II", data, l_off + gid * 4)

        adv = struct.unpack_from(">H", data, hm_off + min(gid, num_hm - 1) * 4)[0]
        advs.append(max(1, min(127, round(adv * quant / em_h))))

        if a == b:
            n_conts.append(0)
            continue

        pos = g_off + a
        n_cont = struct.unpack_from(">h", data, pos)[0]
        if n_cont <= 0:
            n_conts.append(0)
            continue

        ends = struct.unpack_from(f">{n_cont}H", data, pos + 10)
        n_pts = ends[-1] + 1
        inst_len = struct.unpack_from(">H", data, pos + 10 + 2 * n_cont)[0]
        p = pos + 12 + 2 * n_cont + inst_len
        flags: list[int] = []
        while len(flags) < n_pts:
            fl = data[p]
            p += 1
            flags.append(fl)
            if fl & 8:
                rep = data[p]
                p += 1
                flags.extend([fl] * rep)
        xs: list[int] = []
        x = 0
        for fl in flags:
            if fl & 2:
                dx = data[p]
                p += 1
                x += dx if (fl & 16) else -dx
            elif not (fl & 16):
                dx = struct.unpack_from(">h", data, p)[0]
                p += 2
                x += dx
            xs.append(x)
        ys: list[int] = []
        y = 0
        for fl in flags:
            if fl & 4:
                dy = data[p]
                p += 1
                y += dy if (fl & 32) else -dy
            elif not (fl & 32):
                dy = struct.unpack_from(">h", data, p)[0]
                p += 2
                y += dy
            ys.append(y)

        contours: list[list[tuple[int, int, int]]] = []
        start = 0
        for ec in ends:
            pts = [
                (
                    max(0, min(127, round(xs[i] * quant / em_h))),
                    max(0, min(127, round((ascender - ys[i]) * quant / em_h))),
                    flags[i] & 1,
                )
                for i in range(start, ec + 1)
            ]
            clean: list[tuple[int, int, int]] = []
            for pt in pts:
                if not clean or pt[:2] != clean[-1][:2]:
                    clean.append(pt)
            if len(clean) >= 2 and clean[0][:2] == clean[-1][:2]:
                clean.pop()
            changed = True
            while changed and len(clean) >= 4:
                changed = False
                out: list[tuple[int, int, int]] = []
                n = len(clean)
                for i in range(n):
                    pr = clean[(i - 1) % n]
                    cu = clean[i]
                    nx = clean[(i + 1) % n]
                    if pr[2] == 0 and cu[2] == 1 and nx[2] == 0:
                        mx, my = (pr[0] + nx[0]) / 2.0, (pr[1] + nx[1]) / 2.0
                        if abs(cu[0] - mx) <= quad_tol and abs(cu[1] - my) <= quad_tol:
                            changed = True
                            continue
                    if pr[2] == 1 and nx[2] == 1:
                        ddx, ddy = nx[0] - pr[0], nx[1] - pr[1]
                        l2 = ddx * ddx + ddy * ddy
                        if l2 > 0 and abs((cu[0] - pr[0]) * ddy - (cu[1] - pr[1]) * ddx) ** 2 <= on_tol * on_tol * l2:
                            changed = True
                            continue
                    out.append(cu)
                if len(out) >= 3:
                    clean = out
                else:
                    break
            if len(clean) >= 3:
                contours.append(clean)
            start = ec + 1

        n_conts.append(len(contours))
        for c in contours:
            c_lens.append(len(c))
            px = py = 0
            for gx, gy, on in c:
                dxs.append((gx - px) & 0xFF)
                dys.append((gy - py) & 0xFF)
                bit_acc |= (on & 1) << bit_cnt
                bit_cnt += 1
                if bit_cnt == 8:
                    ons.append(bit_acc)
                    bit_acc = 0
                    bit_cnt = 0
                px, py = gx, gy

    if bit_cnt:
        ons.append(bit_acc)

    assert len(advs) == 95 and len(n_conts) == 95
    assert len(c_lens) <= 512 and len(dxs) <= 2048
    raw = (
        struct.pack("<HH", len(c_lens), len(dxs))
        + bytes(advs)
        + bytes(n_conts)
        + bytes(c_lens)
        + bytes(dxs)
        + bytes(dys)
        + bytes(ons)
    )
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    zblob = comp.compress(raw) + comp.flush()
    return raw, zblob, bytes(advs)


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
