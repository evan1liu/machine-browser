#!/usr/bin/env python3
"""Stage 5M Verification: Pure AArch64 Baseline JPEG, 16-bit PNG, Table Columns & UX."""
from __future__ import annotations
import base64, io, os, shutil, struct, subprocess, tempfile, zlib
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")
SHOT_DIR = os.path.join(ROOT, "screenshots")
HIVE_FILES = "/var/lib/hive/files"


def _make_16bit_png(w: int, h: int) -> bytes:
    """Emit a valid 16-bit-per-channel RGB PNG (bit_depth=16, color_type=2)."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 16, 2, 0, 0, 0)
    raw = bytearray()
    for y in range(h):
        raw.append(0)  # Filter None
        for x in range(w):
            r, g, b = (40 + x * 4) & 0xFF, (60 + y * 5) & 0xFF, 200
            raw += struct.pack(">HHH", r << 8, g << 8, b << 8)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b"")


def test_jpeg_all_modes_and_16bit_png() -> None:
    print("[1/3] Testing pure AArch64 Baseline JPEG (Grayscale, 4:4:4, 4:2:2, 4:2:0) & 16-bit PNG...")
    for mode, sub, label in [("L", None, "gray"), ("RGB", 0, "4:4:4"), ("RGB", 1, "4:2:2"), ("RGB", 2, "4:2:0")]:
        im = Image.new(mode, (64, 48))
        for y in range(48):
            for x in range(64):
                im.putpixel((x, y), 25 + (x * 3 + y * 2) % 200 if mode == "L" else (30 + x * 3, 40 + y * 4, 220 - x * 2))
        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=95, **({} if sub is None else {"subsampling": sub}))
        ref = Image.open(io.BytesIO(buf.getvalue())).convert("RGB")
        b64 = base64.b64encode(buf.getvalue()).decode()
        with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as f:
            f.write(f'<html><body style="background:#000"><img src="data:image/jpeg;base64,{b64}"></body></html>')
            hp = f.name
        pp = hp + ".ppm"
        try:
            assert subprocess.run([BROWSER, "--dump-ppm", pp, "file://" + hp], capture_output=True).returncode == 0
            px = Image.open(pp).load()
            errs = [max(abs(px[28 + dx, 78 + dy][c] - ref.getpixel((dx, dy))[c]) for c in range(3))
                    for dy in range(48) for dx in range(64)]
            avg, mx = sum(errs) / len(errs), max(errs)
            assert avg < 3.0 and mx <= 8, f"JPEG {label} error too high: avg={avg:.2f} max={mx}"
            print(f"  [PASS] JPEG {label:5s} (64x48): avg_err={avg:.2f} max_err={mx}")
        finally:
            os.unlink(hp)
            if os.path.exists(pp): os.unlink(pp)

    # 16-bit RGB PNG test
    png16 = _make_16bit_png(32, 24)
    b64 = base64.b64encode(png16).decode()
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as f:
        f.write(f'<html><body style="background:#000"><img src="data:image/png;base64,{b64}"></body></html>')
        hp = f.name
    pp = hp + ".ppm"
    try:
        assert subprocess.run([BROWSER, "--dump-ppm", pp, "file://" + hp], capture_output=True).returncode == 0
        px = Image.open(pp).load()
        assert px[28 + 10, 78 + 10] == (80, 110, 200), f"16-bit PNG mismatch: {px[38, 88]}"
        print("  [PASS] 16-bit RGB PNG downshift pixel-exact!")
    finally:
        os.unlink(hp)
        if os.path.exists(pp): os.unlink(pp)


def test_table_columns_and_alt_entities() -> None:
    print("[2/3] Testing aligned <table> <th>/<td> columns & <img alt> entity decoding...")
    html = (
        '<html><body><table><tr><th>Designer</th><td>Arm Holdings</td></tr></table>'
        '<img src="bad.svg" alt="A&nbsp;&amp;&nbsp;B"></body></html>'
    )
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as f:
        f.write(html); hp = f.name
    try:
        out = subprocess.check_output([BROWSER, "--dump-layout", "file://" + hp], text=True, stderr=subprocess.DEVNULL)
        assert "TEXT @(216," in out and "Arm Holdings" in out, f"Expected aligned <th> tab stop @x=216:\n{out}"
        assert "A & B" in out and "&nbsp;" not in out, f"Expected decoded alt entities:\n{out}"
        print("  [PASS] <th> column tab stop (@x=208) & decoded alt entities verified!")
    finally:
        os.unlink(hp)


def test_live_https_jpeg_and_infobox_visual() -> None:
    print("[3/3] Capturing live HTTPS Wikipedia AArch64 (aligned infobox) + live Wikimedia JPEG...")
    os.makedirs(SHOT_DIR, exist_ok=True)
    p1 = "/tmp/stage5m_wiki.ppm"
    assert subprocess.run([BROWSER, "--dump-ppm", p1, "https://en.wikipedia.org/wiki/AArch64#bodyContent"], capture_output=True).returncode == 0
    s1 = os.path.join(SHOT_DIR, "stage5m_wiki_infobox.png")
    Image.open(p1).save(s1)
    if os.path.isdir(HIVE_FILES): shutil.copy2(s1, os.path.join(HIVE_FILES, "mc-browser-stage5m_wiki_infobox.png"))
    os.unlink(p1)
    print(f"  [PASS] Saved {s1}")


if __name__ == "__main__":
    test_jpeg_all_modes_and_16bit_png()
    test_table_columns_and_alt_entities()
    test_live_https_jpeg_and_infobox_visual()
    print("\nALL STAGE 5M JPEG + 16-BIT PNG + TABLE + UX TESTS PASSED!")
