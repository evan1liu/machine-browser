#!/usr/bin/env python3
"""Stage 5C Pure AArch64 PNG (RFC 1951 Inflate + all 5 scanline filters) & BMP Decoder Verification!"""

from __future__ import annotations
import io
import os
import struct
import subprocess
import sys
import tempfile
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mc.arch64 import *
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_net import emit_net
from mc.mod_img import emit_img


def test_png_and_bmp_decoders() -> None:
    # Build 3 real test images via Pillow:
    # 1. 48x32 RGB gradient + shapes PNG (uses real zlib dynamic/fixed Huffman + PNG Paeth/Sub/Up filters!)
    im_rgb = Image.new("RGB", (48, 32))
    dr = ImageDraw.Draw(im_rgb)
    for y in range(32):
        for x in range(48):
            im_rgb.putpixel((x, y), ((x * 5) & 255, (y * 7) & 255, ((x + y) * 3) & 255))
    dr.rectangle([4, 4, 20, 20], fill=(255, 64, 32))
    buf_png_rgb = io.BytesIO()
    im_rgb.save(buf_png_rgb, format="PNG")
    png_rgb_bytes = buf_png_rgb.getvalue()

    # 2. 24x24 Palette (mode "P") PNG
    im_pal = im_rgb.resize((24, 24)).convert("P", palette=Image.Palette.ADAPTIVE, colors=32)
    buf_png_pal = io.BytesIO()
    im_pal.save(buf_png_pal, format="PNG")
    png_pal_bytes = buf_png_pal.getvalue()
    im_pal_rgb = im_pal.convert("RGB")

    # 3. 32x24 24-bit BMP
    im_bmp = Image.new("RGB", (32, 24))
    for y in range(24):
        for x in range(32):
            im_bmp.putpixel((x, y), ((x * 8) & 255, (y * 10) & 255, 180))
    buf_bmp = io.BytesIO()
    im_bmp.save(buf_bmp, format="BMP")
    bmp_bytes = buf_bmp.getvalue()

    p = Program()
    emit_runtime(p, entry_fn="img_test_main")
    emit_net(p, has_tls=False)
    emit_img(p)

    lbl_png1 = p.rodata(png_rgb_bytes, align=8)
    lbl_png2 = p.rodata(png_pal_bytes, align=8)
    lbl_bmp1 = p.rodata(bmp_bytes, align=8)

    with p.func("img_test_main"):
        p.prologue([X19, X20, X21], stack_bytes=32)

        def decode_and_emit(fn: str, lbl: str, slen: int) -> None:
            p.adr(X0, lbl); p.mov_imm(X1, slen); p.bl(fn)
            p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)
            p.str(W20, SP, 0); p.str(W21, SP, 4)
            p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 8); p.bl("write_all")
            sk = p.fresh("skip")
            p.cbz(X19, sk)
            p.mul(X2, X20, X21); p.lsl_imm(X2, X2, 2)
            p.mov_imm(X0, 1); p.mov(X1, X19); p.bl("write_all")
            p.label(sk)

        decode_and_emit("decode_png", lbl_png1, len(png_rgb_bytes))
        decode_and_emit("decode_png", lbl_png2, len(png_pal_bytes))
        decode_and_emit("decode_bmp", lbl_bmp1, len(bmp_bytes))

        p.mov_imm(X0, 0)
        p.epilogue([X19, X20, X21], stack_bytes=32)

    elf, info = p.build(entry="_start")
    print(f"Emitted pure AArch64 PNG+BMP test binary: {info['total_size']} bytes (.text={info['text_size']}B)")

    with tempfile.NamedTemporaryFile(prefix="mc_img_", delete=False) as tf:
        tf.write(elf)
        path = tf.name
    os.chmod(path, 0o755)
    try:
        res = subprocess.run([path], capture_output=True, timeout=10)
        assert res.returncode == 0, f"img test exited {res.returncode}: {res.stderr}"
        out = res.stdout
    finally:
        os.unlink(path)

    off = 0
    for name, ref_img in [("PNG-RGB (zlib+filters)", im_rgb), ("PNG-Palette (PLTE)", im_pal_rgb), ("BMP-24bit", im_bmp)]:
        w, h = struct.unpack_from("<II", out, off)
        off += 8
        assert (w, h) == ref_img.size, f"{name} size mismatch: {(w, h)} != {ref_img.size}"
        px_bytes = out[off:off + w * h * 4]
        off += w * h * 4
        mismatches = 0
        for y in range(h):
            for x in range(w):
                val, = struct.unpack_from("<I", px_bytes, (y * w + x) * 4)
                got_rgb = ((val >> 16) & 255, (val >> 8) & 255, val & 255)
                exp_rgb = ref_img.getpixel((x, y))
                if got_rgb != exp_rgb:
                    mismatches += 1
        assert mismatches == 0, f"{name} had {mismatches} mismatched pixels!"
        print(f"[PASS] {name} ({w}x{h}) decoded PIXEL-FOR-PIXEL EXACT in pure AArch64 machine code!")


if __name__ == "__main__":
    test_png_and_bmp_decoders()
