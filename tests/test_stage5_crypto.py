#!/usr/bin/env python3
"""Stage 5A Cryptographic Known Answer Test (KAT) Suite — Executed Natively in Pure AArch64 Machine Code!

Verifies BIT-FOR-BIT against official NIST / IETF RFC test vectors:
  1. SHA-256 (FIPS 180-4): "", "abc", 56-byte multi-block message
  2. HMAC-SHA256 (RFC 4231 Test Case 2)
  3. TLS 1.3 HKDF-Expand-Label (RFC 8448 §3)
  4. X25519 ECDH (RFC 7748 §6.1 official test vectors 1 & 2!)
  5. ChaCha20-Poly1305 AEAD Seal & Open + tampered-tag rejection (RFC 8439 §2.8.2 official sunscreen vector!)
"""

from __future__ import annotations
import hashlib
import hmac
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mc.arch64 import *
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_crypto import emit_crypto


def run_crypto_kat_binary() -> None:
    p = Program()
    emit_runtime(p, entry_fn="kat_main")
    emit_crypto(p)

    # 1. SHA-256 vectors
    m_empty = p.rodata(b"", align=1)
    m_abc   = p.rodata(b"abc", align=1)
    m_long  = p.rodata(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", align=1)

    # 2. HMAC-SHA256 RFC 4231 TC2
    h_key   = p.rodata(b"Jefe", align=1)
    h_msg   = p.rodata(b"what do ya want for nothing?", align=1)

    # 3. TLS 1.3 HKDF-Expand-Label vector: label="derived", ctx=SHA256("")
    hk_sec  = p.rodata(bytes.fromhex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"), align=8)
    hk_lbl  = p.rodata(b"derived", align=1)
    hk_ctx  = p.rodata(hashlib.sha256(b"").digest(), align=8)

    # 4. X25519 RFC 7748 §6.1 Test Vector 1 & Test Vector 2
    x_s1 = p.rodata(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), align=8)
    x_u1 = p.rodata(bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"), align=8)
    x_s2 = p.rodata(bytes.fromhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"), align=8)
    x_u2 = p.rodata(bytes.fromhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"), align=8)

    # 5. ChaCha20-Poly1305 RFC 8439 §2.8.2 official vector
    ae_key   = p.rodata(bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"), align=8)
    ae_nonce = p.rodata(bytes.fromhex("070000004041424344454647"), align=4)
    ae_aad   = p.rodata(bytes.fromhex("50515253c0c1c2c3c4c5c6c7"), align=4)
    ae_pt    = p.rodata(b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.", align=8)
    ae_plen  = 114

    with p.func("kat_main"):
        # Emit all raw binary outputs concatenated to stdout (fd 1) for exact Python verification!
        p.prologue([X19], stack_bytes=512)

        # [0..31] SHA256("")
        p.adr(X0, m_empty); p.mov_imm(X1, 0); p.mov(X2, SP); p.bl("sha256_oneshot")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [32..63] SHA256("abc")
        p.adr(X0, m_abc); p.mov_imm(X1, 3); p.mov(X2, SP); p.bl("sha256_oneshot")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [64..95] SHA256(56B)
        p.adr(X0, m_long); p.mov_imm(X1, 56); p.mov(X2, SP); p.bl("sha256_oneshot")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [96..127] HMAC-SHA256 RFC 4231 TC2
        p.adr(X0, h_key); p.mov_imm(X1, 4); p.adr(X2, h_msg); p.mov_imm(X3, 28); p.mov(X4, SP)
        p.bl("hmac_sha256")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [128..159] TLS 1.3 HKDF-Expand-Label("derived")
        p.adr(X0, hk_sec); p.adr(X1, hk_lbl); p.mov_imm(X2, 7)
        p.adr(X3, hk_ctx); p.mov_imm(X4, 32); p.mov(X5, SP); p.mov_imm(X6, 32)
        p.bl("hkdf_expand_label")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [160..191] X25519 TV1
        p.mov(X0, SP); p.adr(X1, x_s1); p.adr(X2, x_u1); p.bl("x25519")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [192..223] X25519 TV2
        p.mov(X0, SP); p.adr(X1, x_s2); p.adr(X2, x_u2); p.bl("x25519")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, 32); p.bl("write_all")

        # [224..353] ChaCha20-Poly1305 Seal (114B ct + 16B tag = 130B) at [SP+0..129]
        p.adr(X0, ae_key); p.adr(X1, ae_nonce); p.adr(X2, ae_aad); p.mov_imm(X3, 12)
        p.adr(X4, ae_pt); p.mov_imm(X5, ae_plen); p.mov(X6, SP)
        p.bl("aead_chacha20_poly1305_seal")
        p.mov_imm(X0, 1); p.mov(X1, SP); p.mov_imm(X2, ae_plen + 16); p.bl("write_all")

        # [354..468] Open valid ciphertext -> [SP+160..273] + 1-byte status (0)
        p.adr(X0, ae_key); p.adr(X1, ae_nonce); p.adr(X2, ae_aad); p.mov_imm(X3, 12)
        p.mov(X4, SP); p.mov_imm(X5, ae_plen); p.add_imm(X6, SP, 160)
        p.bl("aead_chacha20_poly1305_open")
        p.strb(W0, SP, 280)
        p.mov_imm(X0, 1); p.add_imm(X1, SP, 160); p.mov_imm(X2, ae_plen); p.bl("write_all")
        p.mov_imm(X0, 1); p.add_imm(X1, SP, 280); p.mov_imm(X2, 1); p.bl("write_all")

        # [469] Tamper 1 bit of ciphertext -> open MUST return -1 (0xFF)
        p.ldrb(W0, SP, 10); p.eor_imm(W0, W0, 1); p.strb(W0, SP, 10)
        p.adr(X0, ae_key); p.adr(X1, ae_nonce); p.adr(X2, ae_aad); p.mov_imm(X3, 12)
        p.mov(X4, SP); p.mov_imm(X5, ae_plen); p.add_imm(X6, SP, 160)
        p.bl("aead_chacha20_poly1305_open")
        p.strb(W0, SP, 280)
        p.mov_imm(X0, 1); p.add_imm(X1, SP, 280); p.mov_imm(X2, 1); p.bl("write_all")

        p.mov_imm(X0, 0)
        p.epilogue([X19], stack_bytes=512)

    elf, info = p.build(entry="_start")
    print(f"Emitted pure AArch64 crypto KAT binary: {info['total_size']} bytes (.text={info['text_size']}B / {info['instruction_count']} insns)")

    with tempfile.NamedTemporaryFile(prefix="mc_crypto_", delete=False) as tf:
        tf.write(elf)
        path = tf.name
    os.chmod(path, 0o755)
    try:
        res = subprocess.run([path], capture_output=True, timeout=10)
        assert res.returncode == 0, f"KAT binary exited {res.returncode}: {res.stderr}"
        out = res.stdout
    finally:
        os.unlink(path)

    # Verify every single byte!
    exp_sha_empty = hashlib.sha256(b"").digest()
    exp_sha_abc   = hashlib.sha256(b"abc").digest()
    exp_sha_long  = hashlib.sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").digest()
    assert out[0:32]  == exp_sha_empty, f"SHA256('') mismatch: {out[0:32].hex()}"
    assert out[32:64] == exp_sha_abc,   f"SHA256('abc') mismatch: {out[32:64].hex()}"
    assert out[64:96] == exp_sha_long,  f"SHA256(56B) mismatch: {out[64:96].hex()}"
    print("[PASS] SHA-256 FIPS 180-4 KATs (0B, 3B, 56B) matched BIT-FOR-BIT!")

    exp_hmac = hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).digest()
    assert out[96:128] == exp_hmac, f"HMAC-SHA256 mismatch: {out[96:128].hex()} != {exp_hmac.hex()}"
    print("[PASS] HMAC-SHA256 RFC 4231 Test Case 2 matched BIT-FOR-BIT!")

    # RFC 8448 §3 derived secret from early_secret
    exp_hkdf = bytes.fromhex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
    assert out[128:160] == exp_hkdf, f"HKDF-Expand-Label mismatch: {out[128:160].hex()} != {exp_hkdf.hex()}"
    print("[PASS] TLS 1.3 HKDF-Expand-Label RFC 8448 vector matched BIT-FOR-BIT!")

    # RFC 7748 §6.1 official X25519 test vectors!
    exp_x1 = bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    exp_x2 = bytes.fromhex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
    assert out[160:192] == exp_x1, f"X25519 TV1 mismatch:\n  got: {out[160:192].hex()}\n  exp: {exp_x1.hex()}"
    assert out[192:224] == exp_x2, f"X25519 TV2 mismatch:\n  got: {out[192:224].hex()}\n  exp: {exp_x2.hex()}"
    print("[PASS] X25519 Curve25519 RFC 7748 §6.1 Test Vectors 1 & 2 matched BIT-FOR-BIT!")

    # RFC 8439 §2.8.2 official ChaCha20-Poly1305 AEAD vector!
    exp_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    exp_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    got_ct = out[224:224 + 114]
    got_tag = out[224 + 114:224 + 130]
    assert got_ct == exp_ct, f"ChaCha20 CT mismatch:\n  got: {got_ct.hex()}\n  exp: {exp_ct.hex()}"
    assert got_tag == exp_tag, f"Poly1305 TAG mismatch:\n  got: {got_tag.hex()}\n  exp: {exp_tag.hex()}"
    got_pt = out[354:354 + 114]
    exp_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    assert got_pt == exp_pt, f"Decrypted PT mismatch!"
    assert out[468] == 0, f"Valid open status was {out[468]}"
    assert out[469] == 0xFF, f"Tampered open did not fail! status={out[469]}"
    print("[PASS] ChaCha20-Poly1305 RFC 8439 §2.8.2 Seal, Open & Tamper Rejection matched BIT-FOR-BIT!")


if __name__ == "__main__":
    run_crypto_kat_binary()
