#!/usr/bin/env python3
"""Stage 5L: Pure Scalar AArch64 AES-128-GCM KATs + Live Dual-Cipher TLS 1.3 (0x1301) Verification!

Verifies BIT-FOR-BIT natively in emitted AArch64 machine code:
  1. NIST FIPS 197 Appendix B & Appendix C.1 AES-128 block encryption KATs
  2. NIST SP 800-38D (GCM) Test Cases 1, 2, 3, and 4 (seal + open + tampered-tag/CT rejection)
  3. Live Internet RFC 8446 §9.1 TLS_AES_128_GCM_SHA256 (0x1301) handshakes, X.509 verification,
     multi-record HTTPS + GZIP fetches, and full PNG rendering across real production sites!
"""

from __future__ import annotations
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
BROWSER = os.path.join(ROOT, "browser")

from mc.arch64 import *
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_crypto import emit_crypto


def test_aes_gcm_kats() -> None:
    p = Program()
    emit_runtime(p, entry_fn="aes_kat_main")
    emit_crypto(p)

    # FIPS 197 Appendix B & C.1
    k_b  = p.rodata(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"), align=8)
    p_b  = p.rodata(bytes.fromhex("3243f6a8885a308d313198a2e0370734"), align=8)
    k_c1 = p.rodata(bytes.fromhex("000102030405060708090a0b0c0d0e0f"), align=8)
    p_c1 = p.rodata(bytes.fromhex("00112233445566778899aabbccddeeff"), align=8)

    # NIST SP 800-38D / GCM Test Cases 1-4
    z16  = p.rodata(bytes(16), align=8)
    z12  = p.rodata(bytes(12), align=4)

    g_k3 = p.rodata(bytes.fromhex("feffe9928665731c6d6a8f9467308308"), align=8)
    g_iv = p.rodata(bytes.fromhex("cafebabefacedbaddecaf888"), align=4)
    g_p3 = p.rodata(bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
    ), align=8)
    g_a4 = p.rodata(bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"), align=4)

    with p.func("aes_kat_main"):
        # Stack: [0..159] output scratch, [160..255] decrypt scratch
        p.prologue([X19], stack_bytes=256)

        # [0..15] FIPS 197 App B
        p.adr(X0, k_b); p.adr(X1, p_b); p.mov(X2, SP); p.bl("aes128_encrypt_block")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 16); p.bl("write_all")

        # [16..31] FIPS 197 App C.1
        p.adr(X0, k_c1); p.adr(X1, p_c1); p.mov(X2, SP); p.bl("aes128_encrypt_block")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 16); p.bl("write_all")

        # [32..47] GCM TC1: K=0, IV=0, A="", P="" -> 16B tag
        p.adr(X0, z16); p.adr(X1, z12); p.adr(X2, z16); p.mov_imm(X3, 0)
        p.adr(X4, z16); p.mov_imm(X5, 0); p.mov(X6, SP); p.bl("aead_aes128_gcm_seal")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 16); p.bl("write_all")

        # [48..79] GCM TC2: K=0, IV=0, A="", P=0^16 -> 16B CT + 16B tag
        p.adr(X0, z16); p.adr(X1, z12); p.adr(X2, z16); p.mov_imm(X3, 0)
        p.adr(X4, z16); p.mov_imm(X5, 16); p.mov(X6, SP); p.bl("aead_aes128_gcm_seal")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [80..159] GCM TC3: 64B PT, 0B AAD -> 64B CT + 16B tag
        p.adr(X0, g_k3); p.adr(X1, g_iv); p.adr(X2, z16); p.mov_imm(X3, 0)
        p.adr(X4, g_p3); p.mov_imm(X5, 64); p.mov(X6, SP); p.bl("aead_aes128_gcm_seal")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 80); p.bl("write_all")

        # [160..235] GCM TC4: 60B PT, 20B AAD -> 60B CT + 16B tag
        p.adr(X0, g_k3); p.adr(X1, g_iv); p.adr(X2, g_a4); p.mov_imm(X3, 20)
        p.adr(X4, g_p3); p.mov_imm(X5, 60); p.mov(X6, SP); p.bl("aead_aes128_gcm_seal")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 76); p.bl("write_all")

        # [236..296] GCM TC4 open: 1B rc (0) + 60B recovered PT
        p.adr(X0, g_k3); p.adr(X1, g_iv); p.adr(X2, g_a4); p.mov_imm(X3, 20)
        p.mov(X4, SP); p.mov_imm(X5, 60); p.add_imm(X6, SP, 160); p.bl("aead_aes128_gcm_open")
        p.strb(W0, SP, 159)
        p.mov_imm(X0, 1); p.add_imm(X1, SP, 159); p.mov_imm(X2, 61); p.bl("write_all")

        # [297] Tamper 1 bit of tag -> open MUST return -1 (0xFF)!
        p.ldrb(W0, SP, 75); p.eor_imm(W0, W0, 1); p.strb(W0, SP, 75)
        p.adr(X0, g_k3); p.adr(X1, g_iv); p.adr(X2, g_a4); p.mov_imm(X3, 20)
        p.mov(X4, SP); p.mov_imm(X5, 60); p.add_imm(X6, SP, 160); p.bl("aead_aes128_gcm_open")
        p.strb(W0, SP, 159)
        p.mov_imm(X0, 1); p.add_imm(X1, SP, 159); p.mov_imm(X2, 1); p.bl("write_all")

        # [298] Restore tag, tamper 1 bit of CT -> open MUST return -1 (0xFF)!
        p.ldrb(W0, SP, 75); p.eor_imm(W0, W0, 1); p.strb(W0, SP, 75)
        p.ldrb(W0, SP, 0);  p.eor_imm(W0, W0, 0x80); p.strb(W0, SP, 0)
        p.adr(X0, g_k3); p.adr(X1, g_iv); p.adr(X2, g_a4); p.mov_imm(X3, 20)
        p.mov(X4, SP); p.mov_imm(X5, 60); p.add_imm(X6, SP, 160); p.bl("aead_aes128_gcm_open")
        p.strb(W0, SP, 159)
        p.mov_imm(X0, 1); p.add_imm(X1, SP, 159); p.mov_imm(X2, 1); p.bl("write_all")

        p.mov_imm(X0, 0)
        p.epilogue([X19], stack_bytes=256)

    elf, _ = p.build(entry="_start")
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(elf)
        path = tf.name
    try:
        os.chmod(path, 0o755)
        out = subprocess.check_output([path], timeout=10)
    finally:
        os.unlink(path)

    assert len(out) == 299, f"Expected 299 bytes, got {len(out)}"
    exp_b   = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    exp_c1  = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    exp_t1  = bytes.fromhex("58e2fccefa7e3061367f1d57a4e7455a")
    exp_ct2 = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
    exp_ct3 = bytes.fromhex(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
        "4d5c2af327cd64a62cf35abd2ba6fab4"
    )
    exp_ct4 = bytes.fromhex(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        "5bc94fbc3221a5db94fae95ae7121a47"
    )
    exp_p4 = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    )

    assert out[0:16]    == exp_b,   f"FIPS 197 App B mismatch: {out[0:16].hex()}"
    assert out[16:32]   == exp_c1,  f"FIPS 197 App C.1 mismatch: {out[16:32].hex()}"
    assert out[32:48]   == exp_t1,  f"GCM TC1 mismatch: {out[32:48].hex()}"
    assert out[48:80]   == exp_ct2, f"GCM TC2 mismatch: {out[48:80].hex()}"
    assert out[80:160]  == exp_ct3, f"GCM TC3 mismatch: {out[80:160].hex()}"
    assert out[160:236] == exp_ct4, f"GCM TC4 mismatch: {out[160:236].hex()}"
    assert out[236]     == 0,       f"GCM TC4 open failed: rc={out[236]}"
    assert out[237:297] == exp_p4,  f"GCM TC4 plaintext mismatch"
    assert out[297]     == 0xFF,    f"Tampered tag was NOT rejected: rc={out[297]}"
    assert out[298]     == 0xFF,    f"Tampered CT was NOT rejected: rc={out[298]}"
    print("  [PASS] NIST FIPS 197 (App B & C.1) + NIST SP 800-38D GCM (TC 1-4 + tamper rejection) BIT-FOR-BIT EXACT!")


def test_live_tls_aes128_gcm() -> None:
    for host in ("en.wikipedia.org", "github.com", "www.google.com"):
        r = subprocess.run([BROWSER, "--tls-aes", "--tls-info", host], capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, f"--tls-aes --tls-info {host} failed:\n{r.stderr}"
        assert "TLS_AES_128_GCM_SHA256 (0x1301)" in r.stdout, r.stdout
        assert "VERIFIED (RFC 6125)" in r.stdout, r.stdout
        print(f"  [PASS] Live TLS 1.3 AES-128-GCM (0x1301) handshake + X.509 RFC 6125 verified on {host}!")

    # Live multi-record HTTPS + GZIP over TLS_AES_128_GCM_SHA256 (0x1301)
    for url, needle in [
        ("https://example.com", "Example Domain"),
        ("https://news.ycombinator.com", "Hacker News"),
    ]:
        r = subprocess.run([BROWSER, "--tls-aes", "--dump-http", url], capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, f"--tls-aes --dump-http {url} failed:\n{r.stderr}"
        assert "STATUS: 200" in r.stderr, r.stderr
        assert needle in r.stdout, f"Missing {needle!r} from {url}"
        print(f"  [PASS] Live HTTPS GET over TLS_AES_128_GCM_SHA256 (0x1301): {url} ({len(r.stdout):,} bytes)")

    # Live graphical render of Wikipedia AArch64 + remote PNG over AES-128-GCM!
    with tempfile.NamedTemporaryFile(suffix=".ppm", delete=False) as tf:
        ppm_path = tf.name
    try:
        r = subprocess.run(
            [BROWSER, "--tls-aes", "--dump-ppm", ppm_path, "https://en.wikipedia.org/wiki/AArch64"],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        assert "STATUS: 200" in r.stderr, r.stderr
        assert os.path.getsize(ppm_path) > 3_000_000
        print(f"  [PASS] Live Wikipedia AArch64 + remote PNG rendered over TLS_AES_128_GCM_SHA256 ({r.stderr.strip()})")
    finally:
        if os.path.exists(ppm_path):
            os.unlink(ppm_path)


def test_live_x11_cert_inspector() -> None:
    import time
    env = dict(os.environ, DISPLAY=":99", XAUTHORITY="/home/ubuntu/.Xauthority-99")
    proc = subprocess.Popen(
        [BROWSER, "--tls-aes", "https://en.wikipedia.org/wiki/AArch64#bodyContent"],
        env=env,
    )
    try:
        wid = None
        for _ in range(40):
            time.sleep(0.2)
            r = subprocess.run(
                ["xdotool", "search", "--name", "AArch64 Pure Machine-Code Web Browser"],
                capture_output=True, text=True, env=env,
            )
            if r.stdout.strip():
                wid = r.stdout.strip().splitlines()[-1]
                break
        assert wid, "Browser X11 window did not appear"
        time.sleep(1.2)
        # Click the green TLS security badge (162, 26) to open live X.509 Certificate Inspector
        subprocess.check_call(["xdotool", "mousemove", "--window", wid, "162", "26"], env=env)
        subprocess.check_call(["xdotool", "click", "1"], env=env)
        time.sleep(0.6)
        shot = os.path.join(ROOT, "screenshots", "stage5l_x11_cert_inspector.png")
        subprocess.check_call(["import", "-window", wid, shot], env=env)
        from PIL import Image
        im = Image.open(shot).convert("RGB")
        assert im.size == (1280, 820), f"Unexpected size: {im.size}"
        # Verify emerald #34d399 (52, 211, 153) Certificate Inspector header pixels rendered!
        emerald_px = sum(1 for px in im.crop((0, 60, 700, 150)).getdata() if px == (0x34, 0xD3, 0x99))
        assert emerald_px > 500, f"Certificate Inspector emerald header not rendered (px={emerald_px})"
        subprocess.check_call(["xdotool", "key", "q"], env=env)
        proc.wait(timeout=5)
        assert proc.returncode == 0, f"Unexpected exit code: {proc.returncode}"
        print(f"  [PASS] Live X11 green TLS badge click -> Certificate Inspector verified & saved ({shot})")
    finally:
        if proc.poll() is None:
            proc.kill()


if __name__ == "__main__":
    test_aes_gcm_kats()
    test_live_tls_aes128_gcm()
    test_live_x11_cert_inspector()
    print("=== Stage 5L AES-128-GCM + Dual-Cipher TLS 1.3 + Cert Inspector Tests PASSED! ===")
