"""Stage 5A: Pure AArch64 Machine-Code Cryptographic Primitives for TLS 1.3 (ZERO OpenSSL / ZERO libc!).

Implements completely in hand-encoded 32-bit ARMv8-A machine code:
  1. SHA-256 (FIPS 180-4): sha256_init, sha256_update, sha256_final, sha256_oneshot
  2. HMAC-SHA256 & HKDF-SHA256 + TLS 1.3 HKDF-Expand-Label (RFC 5869 / RFC 8446)
  3. X25519 Curve25519 ECDH Montgomery Ladder (RFC 7748) with 4-limb 64-bit GF(2^255-19)
  4. ChaCha20-Poly1305 AEAD (RFC 8439) with 3-limb 64-bit GF(2^130-5)
"""

from __future__ import annotations
import struct
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X16, X17, X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W16, W17, W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program

# SHA-256 constants (FIPS 180-4)
SHA256_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

# SHA-256 context layout (112 bytes)
SHA_OFF_H      = 0x00  # u32[8] (32 B)
SHA_OFF_TOTAL  = 0x20  # u64    (8 B) total bytes processed
SHA_OFF_BUFLEN = 0x28  # u64    (8 B) bytes currently in buf
SHA_OFF_BUF    = 0x30  # u8[64] (64 B)
SHA_CTX_SIZE   = 0x70  # 112 B


def emit_crypto(p: Program) -> None:
    """Emit SHA-256, HMAC-SHA256, HKDF, X25519, and ChaCha20-Poly1305 in raw AArch64 machine code."""

    lbl_sha_iv   = p.rodata(struct.pack("<8I", *SHA256_IV), align=8, name="sha256_iv", dedup=False)
    lbl_sha_k    = p.rodata(struct.pack("<64I", *SHA256_K), align=8, name="sha256_k", dedup=False)
    lbl_tls13    = p.rodata(b"tls13 ", align=1, name="str_tls13_pfx", dedup=False)
    lbl_chacha_c = p.rodata(b"expand 32-byte k", align=4, name="chacha20_const", dedup=False)
    # p - 2 = 2^255 - 21 in little-endian 4x u64 limbs:
    # (0xFFFFFFFFFFFFFFEB, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF)
    lbl_p_minus2 = p.rodata(
        struct.pack("<4Q", 0xFFFFFFFFFFFFFFEB, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF),
        align=8, name="x25519_p_minus2", dedup=False,
    )

    # ==================================================================
    # 1. SHA-256
    # ==================================================================

    with p.func("sha256_init"):
        p.adr(X1, lbl_sha_iv)
        p.ldp(X2, X3, X1, 0)
        p.ldp(X4, X5, X1, 16)
        p.stp(X2, X3, X0, 0)
        p.stp(X4, X5, X0, 16)
        p.str(XZR, X0, SHA_OFF_TOTAL)
        p.str(XZR, X0, SHA_OFF_BUFLEN)
        p.ret()

    # sha256_compress(state=X0, block64=X1)
    with p.func("sha256_compress"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=272)
        # W[0..63] lives at [SP + 0 .. 255]
        p.mov(X19, X0)                 # state ptr

        # Load & byte-swap 16 big-endian u32 words into W[0..15]
        p.mov_imm(X2, 0)
        p.label(".load_w")
        p.ldr_reg(W3, X1, X2, scaled=True)
        p.rev(W3, W3)
        p.str_reg(W3, SP, X2, scaled=True)
        p.add_imm(X2, X2, 1)
        p.cmp_imm(X2, 16)
        p.blo(".load_w")

        # Extend W[16..63]
        p.label(".ext_w")
        # s0 = ror(W[i-15], 7) ^ ror(W[i-15], 18) ^ lsr(W[i-15], 3)
        p.sub_imm(X3, X2, 15); p.ldr_reg(W4, SP, X3, scaled=True)
        p.ror_imm(W5, W4, 7)
        p.ror_imm(W6, W4, 18)
        p.lsr_imm(W7, W4, 3)
        p.eor(W5, W5, W6); p.eor(W5, W5, W7)  # W5 = s0

        # s1 = ror(W[i-2], 17) ^ ror(W[i-2], 19) ^ lsr(W[i-2], 10)
        p.sub_imm(X3, X2, 2); p.ldr_reg(W4, SP, X3, scaled=True)
        p.ror_imm(W6, W4, 17)
        p.ror_imm(W7, W4, 19)
        p.lsr_imm(W8, W4, 10)
        p.eor(W6, W6, W7); p.eor(W6, W6, W8)  # W6 = s1

        p.sub_imm(X3, X2, 16); p.ldr_reg(W4, SP, X3, scaled=True)
        p.sub_imm(X3, X2, 7);  p.ldr_reg(W7, SP, X3, scaled=True)
        p.add(W4, W4, W5)
        p.add(W4, W4, W7)
        p.add(W4, W4, W6)
        p.str_reg(W4, SP, X2, scaled=True)
        p.add_imm(X2, X2, 1)
        p.cmp_imm(X2, 64)
        p.blo(".ext_w")

        # Load working vars a..h into W20..W27
        p.ldr(W20, X19, 0)   # a
        p.ldr(W21, X19, 4)   # b
        p.ldr(W22, X19, 8)   # c
        p.ldr(W23, X19, 12)  # d
        p.ldr(W24, X19, 16)  # e
        p.ldr(W25, X19, 20)  # f
        p.ldr(W26, X19, 24)  # g
        p.ldr(W27, X19, 28)  # h

        p.adr(X10, lbl_sha_k)
        p.mov_imm(X11, 0)              # round i = 0..63
        p.label(".round")
        # S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
        p.ror_imm(W0, W24, 6)
        p.ror_imm(W1, W24, 11)
        p.ror_imm(W2, W24, 25)
        p.eor(W0, W0, W1); p.eor(W0, W0, W2)  # W0 = S1
        # ch = (e & f) ^ (~e & g)
        p.and_(W1, W24, W25)
        p.bic(W2, W26, W24)
        p.eor(W1, W1, W2)                     # W1 = ch
        # temp1 = h + S1 + ch + K[i] + W[i]
        p.ldr_reg(W2, X10, X11, scaled=True)  # K[i]
        p.ldr_reg(W3, SP, X11, scaled=True)   # W[i]
        p.add(W4, W27, W0)
        p.add(W4, W4, W1)
        p.add(W4, W4, W2)
        p.add(W4, W4, W3)                     # W4 = temp1

        # S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
        p.ror_imm(W0, W20, 2)
        p.ror_imm(W1, W20, 13)
        p.ror_imm(W2, W20, 22)
        p.eor(W0, W0, W1); p.eor(W0, W0, W2)  # W0 = S0
        # maj = (a & b) ^ (a & c) ^ (b & c)
        p.and_(W1, W20, W21)
        p.and_(W2, W20, W22)
        p.and_(W3, W21, W22)
        p.eor(W1, W1, W2); p.eor(W1, W1, W3)  # W1 = maj
        p.add(W5, W0, W1)                     # W5 = temp2

        # Shift working registers
        p.mov(W27, W26)
        p.mov(W26, W25)
        p.mov(W25, W24)
        p.add(W24, W23, W4)            # e = d + temp1
        p.mov(W23, W22)
        p.mov(W22, W21)
        p.mov(W21, W20)
        p.add(W20, W4, W5)             # a = temp1 + temp2

        p.add_imm(X11, X11, 1)
        p.cmp_imm(X11, 64)
        p.blo(".round")

        # Add back into state[0..7]
        for idx, reg in enumerate((W20, W21, W22, W23, W24, W25, W26, W27)):
            p.ldr(W0, X19, idx * 4)
            p.add(W0, W0, reg)
            p.str(W0, X19, idx * 4)

        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=272)

    # sha256_update(ctx=X0, data=X1, len=X2)
    with p.func("sha256_update"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)                 # ctx
        p.mov(X20, X1)                 # data
        p.mov(X21, X2)                 # remaining
        p.cbz(X21, ".done")

        p.ldr(X3, X19, SHA_OFF_TOTAL)
        p.add(X3, X3, X21)
        p.str(X3, X19, SHA_OFF_TOTAL)

        p.ldr(X22, X19, SHA_OFF_BUFLEN)
        p.cbz(X22, ".full_blocks")

        # Fill partial buffer up to 64
        p.mov_imm(X3, 64)
        p.sub(X3, X3, X22)             # need
        p.cmp(X21, X3)
        p.csel(X4, X21, X3, "lo")      # take = min(rem, need)
        p.add_imm(X0, X19, SHA_OFF_BUF)
        p.add(X0, X0, X22)
        p.mov(X1, X20)
        p.mov(X2, X4)
        p.sub_imm(SP, SP, 16); p.str(X4, SP, 0)
        p.bl("memcpy")
        p.ldr(X4, SP, 0); p.add_imm(SP, SP, 16)
        p.add(X20, X20, X4)
        p.sub(X21, X21, X4)
        p.add(X22, X22, X4)
        p.str(X22, X19, SHA_OFF_BUFLEN)
        p.cmp_imm(X22, 64)
        p.blo(".done")
        p.mov(X0, X19)
        p.add_imm(X1, X19, SHA_OFF_BUF)
        p.bl("sha256_compress")
        p.str(XZR, X19, SHA_OFF_BUFLEN)

        p.label(".full_blocks")
        p.cmp_imm(X21, 64)
        p.blo(".tail")
        p.mov(X0, X19)
        p.mov(X1, X20)
        p.bl("sha256_compress")
        p.add_imm(X20, X20, 64)
        p.sub_imm(X21, X21, 64)
        p.b(".full_blocks")

        p.label(".tail")
        p.cbz(X21, ".done")
        p.add_imm(X0, X19, SHA_OFF_BUF)
        p.mov(X1, X20)
        p.mov(X2, X21)
        p.bl("memcpy")
        p.str(X21, X19, SHA_OFF_BUFLEN)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # sha256_final(ctx=X0, out32=X1) — non-destructive! Copies ctx onto stack first!
    with p.func("sha256_final"):
        p.prologue([X19, X20], stack_bytes=128)
        p.mov(X19, X1)                 # out32
        p.mov(X1, X0)                  # src ctx
        p.mov(X0, SP)                  # local copy of ctx
        p.mov_imm(X2, SHA_CTX_SIZE)
        p.bl("memcpy")

        p.ldr(X20, SP, SHA_OFF_BUFLEN)
        p.add_imm(X9, SP, SHA_OFF_BUF)
        # Append 0x80
        p.mov_imm(W0, 0x80)
        p.strb_reg(W0, X9, X20)
        p.add_imm(X20, X20, 1)

        p.cmp_imm(X20, 56)
        p.bls(".zero_pad")
        # Zero rest of this block, compress, reset to 0
        p.add(X0, X9, X20)
        p.mov_imm(X1, 0)
        p.mov_imm(X2, 64); p.sub(X2, X2, X20)
        p.bl("memset")
        p.mov(X0, SP); p.add_imm(X1, SP, SHA_OFF_BUF); p.bl("sha256_compress")
        p.mov_imm(X20, 0)

        p.label(".zero_pad")
        p.add_imm(X9, SP, SHA_OFF_BUF)
        p.add(X0, X9, X20)
        p.mov_imm(X1, 0)
        p.mov_imm(X2, 56); p.sub(X2, X2, X20)
        p.bl("memset")

        # Append 64-bit big-endian bit length at buf[56..63]
        p.ldr(X0, SP, SHA_OFF_TOTAL)
        p.lsl_imm(X0, X0, 3)           # bytes * 8 = bits
        p.rev(X0, X0)
        p.str(X0, SP, SHA_OFF_BUF + 56)

        p.mov(X0, SP); p.add_imm(X1, SP, SHA_OFF_BUF); p.bl("sha256_compress")

        # Write 8 big-endian u32 words to out32
        p.mov_imm(X2, 0)
        p.label(".out_loop")
        p.ldr_reg(W0, SP, X2, scaled=True)
        p.rev(W0, W0)
        p.str_reg(W0, X19, X2, scaled=True)
        p.add_imm(X2, X2, 1)
        p.cmp_imm(X2, 8)
        p.blo(".out_loop")

        p.epilogue([X19, X20], stack_bytes=128)

    # sha256_oneshot(data=X0, len=X1, out32=X2)
    with p.func("sha256_oneshot"):
        p.prologue([X19, X20, X21], stack_bytes=128)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)
        p.mov(X0, SP); p.bl("sha256_init")
        p.mov(X0, SP); p.mov(X1, X19); p.mov(X2, X20); p.bl("sha256_update")
        p.mov(X0, SP); p.mov(X1, X21); p.bl("sha256_final")
        p.epilogue([X19, X20, X21], stack_bytes=128)

    # ==================================================================
    # 2. HMAC-SHA256, HKDF-Extract, HKDF-Expand, TLS 1.3 HKDF-Expand-Label
    # ==================================================================

    # hmac_sha256(key=X0, klen=X1, msg=X2, mlen=X3, out32=X4)
    with p.func("hmac_sha256"):
        # Stack: [0..63]=k_pad, [64..95]=inner_hash, [96..207]=sha_ctx
        p.prologue([X19, X20, X21, X22, X23], stack_bytes=224)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3); p.mov(X23, X4)

        # Zero k_pad[64]
        p.mov(X0, SP); p.mov_imm(X1, 0); p.mov_imm(X2, 64); p.bl("memset")
        p.cmp_imm(X20, 64); p.bhi(".hash_key")
        p.mov(X0, SP); p.mov(X1, X19); p.mov(X2, X20); p.bl("memcpy")
        p.b(".do_inner")
        p.label(".hash_key")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, SP); p.bl("sha256_oneshot")

        # XOR k_pad with 0x36
        p.label(".do_inner")
        p.mov_imm(X2, 0)
        p.label(".x36")
        p.ldrb_reg(W0, SP, X2); p.mov_imm(W1, 0x36); p.eor(W0, W0, W1); p.strb_reg(W0, SP, X2)
        p.add_imm(X2, X2, 1); p.cmp_imm(X2, 64); p.blo(".x36")

        p.add_imm(X0, SP, 96); p.bl("sha256_init")
        p.add_imm(X0, SP, 96); p.mov(X1, SP); p.mov_imm(X2, 64); p.bl("sha256_update")
        p.add_imm(X0, SP, 96); p.mov(X1, X21); p.mov(X2, X22); p.bl("sha256_update")
        p.add_imm(X0, SP, 96); p.add_imm(X1, SP, 64); p.bl("sha256_final")

        # XOR k_pad with (0x36 ^ 0x5C) = 0x6A -> yields k ^ 0x5C!
        p.mov_imm(X2, 0)
        p.label(".x5c")
        p.ldrb_reg(W0, SP, X2); p.mov_imm(W1, 0x6A); p.eor(W0, W0, W1); p.strb_reg(W0, SP, X2)
        p.add_imm(X2, X2, 1); p.cmp_imm(X2, 64); p.blo(".x5c")

        p.add_imm(X0, SP, 96); p.bl("sha256_init")
        p.add_imm(X0, SP, 96); p.mov(X1, SP); p.mov_imm(X2, 64); p.bl("sha256_update")
        p.add_imm(X0, SP, 96); p.add_imm(X1, SP, 64); p.mov_imm(X2, 32); p.bl("sha256_update")
        p.add_imm(X0, SP, 96); p.mov(X1, X23); p.bl("sha256_final")

        p.epilogue([X19, X20, X21, X22, X23], stack_bytes=224)

    # hkdf_expand_label(secret32=X0, label=X1, llen=X2, ctx=X3, clen=X4, out=X5, outlen=X6)
    # Supports outlen <= 32 (all TLS 1.3 labels use outlen = 12, 16, or 32 -> 1 HKDF block!)
    with p.func("hkdf_expand_label"):
        # Stack: [0..159] = HkdfLabel || 0x01, [160..191] = tmp32
        p.prologue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=208)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(X23, X4); p.mov(X24, X5); p.mov(X25, X6)

        p.mov(X9, SP)
        # u16be(outlen)
        p.lsr_imm(W0, W25, 8); p.strb_post(W0, X9, 1)
        p.strb_post(W25, X9, 1)
        # u8(6 + llen)
        p.add_imm(W0, W21, 6); p.strb_post(W0, X9, 1)
        # "tls13 "
        p.adr(X1, lbl_tls13)
        p.mov(X0, X9); p.mov_imm(X2, 6); p.bl("memcpy")
        p.add_imm(X9, X9, 6)
        # label[0..llen-1]
        p.mov(X0, X9); p.mov(X1, X20); p.mov(X2, X21)
        p.str(X9, SP, 192); p.bl("memcpy"); p.ldr(X9, SP, 192)
        p.add(X9, X9, X21)
        # u8(clen)
        p.strb_post(W23, X9, 1)
        # ctx[0..clen-1]
        p.cbz(X23, ".no_ctx")
        p.mov(X0, X9); p.mov(X1, X22); p.mov(X2, X23)
        p.str(X9, SP, 192); p.bl("memcpy"); p.ldr(X9, SP, 192)
        p.add(X9, X9, X23)
        p.label(".no_ctx")
        # HKDF-Expand counter byte 0x01
        p.mov_imm(W0, 1); p.strb_post(W0, X9, 1)

        p.mov(X10, SP)
        p.sub(X3, X9, X10)             # mlen
        p.mov(X0, X19)                 # key = secret32
        p.mov_imm(X1, 32)
        p.mov(X2, SP)                  # msg
        p.add_imm(X4, SP, 160)         # out32 = tmp32
        p.bl("hmac_sha256")

        p.mov(X0, X24); p.add_imm(X1, SP, 160); p.mov(X2, X25); p.bl("memcpy")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=208)

    # ==================================================================
    # 3. X25519 (Curve25519 ECDH, RFC 7748) — 4-limb 64-bit GF(2^255 - 19)
    # ==================================================================

    # fe_add(out=X0, a=X1, b=X2)
    with p.func("fe_add"):
        p.ldp(X3, X4, X1, 0);  p.ldp(X5, X6, X1, 16)
        p.ldp(X7, X8, X2, 0);  p.ldp(X9, X10, X2, 16)
        p.adds(X3, X3, X7)
        p.adcs(X4, X4, X8)
        p.adcs(X5, X5, X9)
        p.adcs(X6, X6, X10)
        p.adc(X11, XZR, XZR)           # carry in {0, 1}
        p.mov_imm(X12, 38)
        p.mul(X11, X11, X12)
        p.adds(X3, X3, X11)
        p.adcs(X4, X4, XZR)
        p.adcs(X5, X5, XZR)
        p.adcs(X6, X6, XZR)
        p.adc(X11, XZR, XZR)
        p.mul(X11, X11, X12)
        p.add(X3, X3, X11)
        p.stp(X3, X4, X0, 0); p.stp(X5, X6, X0, 16)
        p.ret()

    # fe_sub(out=X0, a=X1, b=X2)
    with p.func("fe_sub"):
        p.ldp(X3, X4, X1, 0);  p.ldp(X5, X6, X1, 16)
        p.ldp(X7, X8, X2, 0);  p.ldp(X9, X10, X2, 16)
        p.subs(X3, X3, X7)
        p.sbcs(X4, X4, X8)
        p.sbcs(X5, X5, X9)
        p.sbcs(X6, X6, X10)
        # If borrow (C == 0, i.e. cc/lo), subtract 38!
        p.mov_imm(X12, 38)
        p.csel(X11, X12, XZR, "cc")
        p.subs(X3, X3, X11)
        p.sbcs(X4, X4, XZR)
        p.sbcs(X5, X5, XZR)
        p.sbcs(X6, X6, XZR)
        p.csel(X11, X12, XZR, "cc")
        p.sub(X3, X3, X11)
        p.stp(X3, X4, X0, 0); p.stp(X5, X6, X0, 16)
        p.ret()

    # fe_mul(out=X0, a=X1, b=X2) — full 4x4 256x256 -> 512 -> mod (2^255-19)
    with p.func("fe_mul"):
        p.prologue([X19, X20, X21], stack_bytes=64)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)

        # Zero 8 limbs t[0..7] at [SP+0..63]
        p.stp(XZR, XZR, SP, 0);  p.stp(XZR, XZR, SP, 16)
        p.stp(XZR, XZR, SP, 32); p.stp(XZR, XZR, SP, 48)

        p.mov_imm(X3, 0)               # i = 0..3
        p.label(".iloop")
        p.ldr_reg(X4, X20, X3, scaled=True)  # a[i]
        p.mov_imm(X5, 0)               # carry = 0
        p.mov_imm(X6, 0)               # j = 0..3
        p.label(".jloop")
        p.ldr_reg(X7, X21, X6, scaled=True)  # b[j]
        p.mul(X8, X4, X7)              # lo
        p.umulh(X9, X4, X7)            # hi
        p.add(X10, X3, X6)             # i + j
        p.ldr_reg(X11, SP, X10, scaled=True)
        p.adds(X11, X11, X8)
        p.adc(X9, X9, XZR)
        p.adds(X11, X11, X5)
        p.adc(X5, X9, XZR)             # new carry
        p.str_reg(X11, SP, X10, scaled=True)
        p.add_imm(X6, X6, 1)
        p.cmp_imm(X6, 4); p.blo(".jloop")
        p.add_imm(X10, X3, 4)
        p.str_reg(X5, SP, X10, scaled=True)
        p.add_imm(X3, X3, 1)
        p.cmp_imm(X3, 4); p.blo(".iloop")

        # Reduce t[4..7] * 38 into t[0..3]
        p.mov_imm(X12, 38)
        p.mov_imm(X5, 0)               # carry
        p.mov_imm(X3, 0)               # i = 0..3
        p.label(".rloop")
        p.add_imm(X10, X3, 4)
        p.ldr_reg(X7, SP, X10, scaled=True)
        p.mul(X8, X7, X12)             # lo
        p.umulh(X9, X7, X12)           # hi
        p.ldr_reg(X11, SP, X3, scaled=True)
        p.adds(X11, X11, X8)
        p.adc(X9, X9, XZR)
        p.adds(X11, X11, X5)
        p.adc(X5, X9, XZR)
        p.str_reg(X11, SP, X3, scaled=True)
        p.add_imm(X3, X3, 1)
        p.cmp_imm(X3, 4); p.blo(".rloop")

        # Fold final carry * 38 twice into (r0..r3)
        p.ldp(X3, X4, SP, 0); p.ldp(X6, X7, SP, 16)
        p.mul(X8, X5, X12)
        p.adds(X3, X3, X8)
        p.adcs(X4, X4, XZR)
        p.adcs(X6, X6, XZR)
        p.adcs(X7, X7, XZR)
        p.adc(X5, XZR, XZR)
        p.mul(X8, X5, X12)
        p.add(X3, X3, X8)
        p.stp(X3, X4, X19, 0); p.stp(X6, X7, X19, 16)
        p.epilogue([X19, X20, X21], stack_bytes=64)

    # fe_cswap(a=X0, b=X1, swap=X2) — constant-time conditional swap of 32-byte field elements
    with p.func("fe_cswap"):
        p.neg(X2, X2)                  # mask = 0 if swap==0 else 0xFFFFFFFFFFFFFFFF
        for off in (0, 8, 16, 24):
            p.ldr(X3, X0, off); p.ldr(X4, X1, off)
            p.eor(X5, X3, X4); p.and_(X5, X5, X2)
            p.eor(X3, X3, X5); p.eor(X4, X4, X5)
            p.str(X3, X0, off); p.str(X4, X1, off)
        p.ret()

    # fe_inv(out=X0, z=X1) — Fermat z^(2^255 - 21) mod p
    with p.func("fe_inv"):
        # Stack: [0..31] = acc (1), [32..63] = base (z)
        p.prologue([X19, X20, X21, X22], stack_bytes=64)
        p.mov(X19, X0)                 # out
        p.mov_imm(X2, 1)
        p.stp(X2, XZR, SP, 0); p.stp(XZR, XZR, SP, 16)   # acc = 1
        p.ldp(X2, X3, X1, 0); p.ldp(X4, X5, X1, 16)
        p.stp(X2, X3, SP, 32); p.stp(X4, X5, SP, 48)     # base = z

        p.adr(X20, lbl_p_minus2)
        p.mov_imm(X21, 0)              # bit index 0..254
        p.label(".loop")
        # Check bit X21 of p_minus2
        p.lsr_imm(X2, X21, 6)          # limb idx 0..3
        p.ldr_reg(X3, X20, X2, scaled=True)
        p.and_imm(X4, X21, 63)
        p.lsr(X3, X3, X4)
        p.tbz(X3, 0, ".sq")
        p.mov(X0, SP); p.mov(X1, SP); p.add_imm(X2, SP, 32); p.bl("fe_mul")
        p.label(".sq")
        p.add_imm(X0, SP, 32); p.add_imm(X1, SP, 32); p.add_imm(X2, SP, 32); p.bl("fe_mul")
        p.add_imm(X21, X21, 1)
        p.cmp_imm(X21, 255); p.blo(".loop")

        p.ldp(X2, X3, SP, 0); p.ldp(X4, X5, SP, 16)
        p.stp(X2, X3, X19, 0); p.stp(X4, X5, X19, 16)
        p.epilogue([X19, X20, X21, X22], stack_bytes=64)

    # fe_reduce_canonical(out=X0, a=X1) — reduces [0, 2^256-1] into [0, 2^255-20]
    with p.func("fe_reduce_canonical"):
        p.ldp(X2, X3, X1, 0); p.ldp(X4, X5, X1, 16)
        # Fold bit 255 twice: hi = X5 >> 63, X5 &= 0x7FFFFFFFFFFFFFFF, add hi * 19
        p.mov_imm(X10, 19)
        for _ in range(2):
            p.lsr_imm(X6, X5, 63)
            p.and_imm(X5, X5, 0x7FFFFFFFFFFFFFFF)
            p.mul(X6, X6, X10)
            p.adds(X2, X2, X6)
            p.adcs(X3, X3, XZR)
            p.adcs(X4, X4, XZR)
            p.adc(X5, X5, XZR)
        # Trial subtract p = (0xFFFFFFFFFFFFFFED, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF)
        p.mov_imm(X6, 0xFFFFFFFFFFFFFFED)
        p.mov_imm(X7, 0xFFFFFFFFFFFFFFFF)
        p.mov_imm(X8, 0x7FFFFFFFFFFFFFFF)
        p.subs(X11, X2, X6)
        p.sbcs(X12, X3, X7)
        p.sbcs(X13, X4, X7)
        p.sbcs(X14, X5, X8)
        # If no borrow (cs/hs), select subtracted limbs!
        p.csel(X2, X11, X2, "cs")
        p.csel(X3, X12, X3, "cs")
        p.csel(X4, X13, X4, "cs")
        p.csel(X5, X14, X5, "cs")
        p.stp(X2, X3, X0, 0); p.stp(X4, X5, X0, 16)
        p.ret()

    # x25519(out32=X0, scalar32=X1, u32=X2) — RFC 7748 Montgomery Ladder
    with p.func("x25519"):
        # Stack layout (384 bytes = 12 * 32B field elements):
        #   0: k[32] (clamped scalar)
        #  32: x_1 (u with MSB cleared)
        #  64: x_2 (= 1)
        #  96: z_2 (= 0)
        # 128: x_3 (= x_1)
        # 160: z_3 (= 1)
        # 192: A   224: AA   256: B   288: BB   320: E   352: C/D/a24 tmp
        p.prologue([X19, X20, X21, X22], stack_bytes=416)
        p.mov(X19, X0)                 # out32

        # Copy & clamp scalar k at [SP+0]
        p.ldp(X3, X4, X1, 0); p.ldp(X5, X6, X1, 16)
        p.stp(X3, X4, SP, 0); p.stp(X5, X6, SP, 16)
        p.ldrb(W3, SP, 0);  p.and_imm(W3, W3, 0xF8); p.strb(W3, SP, 0)
        p.ldrb(W3, SP, 31); p.and_imm(W3, W3, 0x7F); p.orr_imm(W3, W3, 0x40); p.strb(W3, SP, 31)

        # Copy u -> x_1 [SP+32] & x_3 [SP+128], clearing MSB (bit 255) per RFC 7748
        p.ldp(X3, X4, X2, 0); p.ldp(X5, X6, X2, 16)
        p.and_imm(X6, X6, 0x7FFFFFFFFFFFFFFF)
        p.stp(X3, X4, SP, 32);  p.stp(X5, X6, SP, 48)
        p.stp(X3, X4, SP, 128); p.stp(X5, X6, SP, 144)

        # x_2 = 1 [SP+64], z_2 = 0 [SP+96], z_3 = 1 [SP+160], a24 = 121665 [SP+384]
        p.mov_imm(X3, 1)
        p.stp(X3, XZR, SP, 64);  p.stp(XZR, XZR, SP, 80)
        p.stp(XZR, XZR, SP, 96); p.stp(XZR, XZR, SP, 112)
        p.stp(X3, XZR, SP, 160); p.stp(XZR, XZR, SP, 176)
        p.mov_imm(X3, 121665)
        p.stp(X3, XZR, SP, 384); p.stp(XZR, XZR, SP, 400)

        p.mov_imm(X20, 0)              # swap = 0
        p.mov_imm(X21, 254)            # t = 254 down to 0

        def fe_op(fn: str, dst: int, a: int, b: int) -> None:
            p.add_imm(X0, SP, dst); p.add_imm(X1, SP, a); p.add_imm(X2, SP, b); p.bl(fn)

        p.label(".ladder")
        # k_t = (k[t >> 3] >> (t & 7)) & 1
        p.lsr_imm(X2, X21, 3)
        p.ldrb_reg(W3, SP, X2)
        p.and_imm(W4, W21, 7)
        p.lsr(W3, W3, W4)
        p.and_imm(X22, X3, 1)          # X22 = k_t

        p.eor(X20, X20, X22)           # swap ^= k_t
        p.add_imm(X0, SP, 64); p.add_imm(X1, SP, 128); p.mov(X2, X20); p.bl("fe_cswap")
        p.add_imm(X0, SP, 96); p.add_imm(X1, SP, 160); p.mov(X2, X20); p.bl("fe_cswap")
        p.mov(X20, X22)                # swap = k_t

        # RFC 7748 Montgomery ladder step:
        # A = x_2 + z_2 (192); AA = A^2 (224)
        fe_op("fe_add", 192, 64, 96)
        fe_op("fe_mul", 224, 192, 192)
        # B = x_2 - z_2 (256); BB = B^2 (288)
        fe_op("fe_sub", 256, 64, 96)
        fe_op("fe_mul", 288, 256, 256)
        # E = AA - BB (320)
        fe_op("fe_sub", 320, 224, 288)
        # C = x_3 + z_3 (352); D = x_3 - z_3 (64 temp); DA = D * A (64); CB = C * B (96 temp)
        fe_op("fe_add", 352, 128, 160)
        fe_op("fe_sub", 64,  128, 160) # D in 64 (x_2 no longer needed!)
        fe_op("fe_mul", 64,  64,  192) # DA in 64
        fe_op("fe_mul", 96,  352, 256) # CB in 96
        # x_3 = (DA + CB)^2 (128); z_3 = x_1 * (DA - CB)^2 (160)
        fe_op("fe_add", 192, 64,  96)
        fe_op("fe_mul", 128, 192, 192) # new x_3
        fe_op("fe_sub", 256, 64,  96)
        fe_op("fe_mul", 256, 256, 256)
        fe_op("fe_mul", 160, 32,  256) # new z_3
        # x_2 = AA * BB (64); z_2 = E * (AA + a24 * E) (96)
        fe_op("fe_mul", 64,  224, 288) # new x_2
        fe_op("fe_mul", 352, 384, 320) # a24 * E
        fe_op("fe_add", 352, 224, 352) # AA + a24 * E
        fe_op("fe_mul", 96,  320, 352) # new z_2

        p.subs_imm(X21, X21, 1)
        p.bge(".ladder")

        # Final cswap
        p.add_imm(X0, SP, 64); p.add_imm(X1, SP, 128); p.mov(X2, X20); p.bl("fe_cswap")
        p.add_imm(X0, SP, 96); p.add_imm(X1, SP, 160); p.mov(X2, X20); p.bl("fe_cswap")

        # out = x_2 * inv(z_2) mod p (canonical)
        p.add_imm(X0, SP, 192); p.add_imm(X1, SP, 96); p.bl("fe_inv")
        fe_op("fe_mul", 224, 64, 192)
        p.mov(X0, X19); p.add_imm(X1, SP, 224); p.bl("fe_reduce_canonical")

        p.epilogue([X19, X20, X21, X22], stack_bytes=416)

    # ==================================================================
    # 4. ChaCha20 + Poly1305 AEAD (RFC 8439)
    # ==================================================================

    # chacha20_block(key32=X0, counter=W1, nonce12=X2, out64=X3)
    lbl_qr_idx = p.rodata(bytes([
        0, 4, 8, 12,  1, 5, 9, 13,  2, 6, 10, 14,  3, 7, 11, 15,
        0, 5, 10, 15, 1, 6, 11, 12, 2, 7, 8, 13,   3, 4, 9, 14,
    ]), align=4, name="chacha20_qr_idx", dedup=False)
    with p.func("chacha20_block"):
        # Stack: [0..63]=init[16], [64..127]=work[16]
        p.prologue([X19], stack_bytes=128)
        p.mov(X19, X3)                 # out64

        # Build initial 16-word state at [SP+0..63]
        p.adr(X9, lbl_chacha_c)
        p.ldp(X10, X11, X9, 0);  p.stp(X10, X11, SP, 0)
        p.ldp(X10, X11, X0, 0);  p.stp(X10, X11, SP, 16)
        p.ldp(X10, X11, X0, 16); p.stp(X10, X11, SP, 32)
        p.str(W1, SP, 48)
        p.ldr(W10, X2, 0); p.str(W10, SP, 52)
        p.ldr(W10, X2, 4); p.str(W10, SP, 56)
        p.ldr(W10, X2, 8); p.str(W10, SP, 60)

        # Copy init[0..15] -> work[0..15] at SP+64
        for off in (0, 16, 32, 48):
            p.ldp(X10, X11, SP, off); p.stp(X10, X11, SP, 64 + off)

        p.add_imm(X4, SP, 64)          # X4 = &work[0]
        p.adr(X5, lbl_qr_idx)          # X5 = qr index table (32B)
        p.mov_imm(X9, 10)              # 10 double rounds
        p.label(".dround")
        p.mov_imm(X10, 0)              # 8 quarter rounds
        p.label(".qloop")
        p.ldrb_reg(W11, X5, X10); p.add_imm(X10, X10, 1)
        p.ldrb_reg(W12, X5, X10); p.add_imm(X10, X10, 1)
        p.ldrb_reg(W13, X5, X10); p.add_imm(X10, X10, 1)
        p.ldrb_reg(W14, X5, X10); p.add_imm(X10, X10, 1)
        p.ldr_reg(W0, X4, X11, scaled=True)
        p.ldr_reg(W1, X4, X12, scaled=True)
        p.ldr_reg(W2, X4, X13, scaled=True)
        p.ldr_reg(W3, X4, X14, scaled=True)
        p.add(W0, W0, W1); p.eor(W3, W3, W0); p.ror_imm(W3, W3, 16)
        p.add(W2, W2, W3); p.eor(W1, W1, W2); p.ror_imm(W1, W1, 20)
        p.add(W0, W0, W1); p.eor(W3, W3, W0); p.ror_imm(W3, W3, 24)
        p.add(W2, W2, W3); p.eor(W1, W1, W2); p.ror_imm(W1, W1, 25)
        p.str_reg(W0, X4, X11, scaled=True)
        p.str_reg(W1, X4, X12, scaled=True)
        p.str_reg(W2, X4, X13, scaled=True)
        p.str_reg(W3, X4, X14, scaled=True)
        p.cmp_imm(X10, 32); p.blo(".qloop")
        p.subs_imm(X9, X9, 1); p.bne(".dround")

        # out[i] = init[i] + work[i]
        p.mov_imm(X10, 0)
        p.label(".add_out")
        p.ldr_reg(W0, SP, X10, scaled=True)
        p.ldr_reg(W1, X4, X10, scaled=True)
        p.add(W0, W0, W1)
        p.str_reg(W0, X19, X10, scaled=True)
        p.add_imm(X10, X10, 1)
        p.cmp_imm(X10, 16); p.blo(".add_out")

        p.epilogue([X19], stack_bytes=128)

    # chacha20_xor(key32=X0, counter=W1, nonce12=X2, inp=X3, out=X4, len=X5)
    with p.func("chacha20_xor"):
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=64)
        p.mov(X19, X0); p.mov(W20, W1); p.mov(X21, X2)
        p.mov(X22, X3); p.mov(X23, X4); p.mov(X24, X5)

        p.label(".bloop")
        p.cbz(X24, ".done")
        p.mov(X0, X19); p.mov(W1, W20); p.mov(X2, X21); p.mov(X3, SP)
        p.bl("chacha20_block")
        p.add_imm(W20, W20, 1)

        p.mov_imm(X9, 64)
        p.cmp(X24, X9); p.csel(X9, X24, X9, "lo")  # chunk = min(rem, 64)
        p.mov_imm(X10, 0)
        p.label(".xloop")
        p.cmp(X10, X9); p.bhs(".next")
        p.ldrb_reg(W0, X22, X10)
        p.ldrb_reg(W1, SP, X10)
        p.eor(W0, W0, W1)
        p.strb_reg(W0, X23, X10)
        p.add_imm(X10, X10, 1)
        p.b(".xloop")

        p.label(".next")
        p.add(X22, X22, X9)
        p.add(X23, X23, X9)
        p.sub(X24, X24, X9)
        p.b(".bloop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=64)

    # _poly1305_block(state_ptr=X0, m0=X1, m1=X2, pad_hi=X3)
    # state_ptr layout (56 bytes): [0]=h0, [8]=h1, [16]=h2, [24]=r0, [32]=r1, [40]=s1
    with p.func("_poly1305_block"):
        p.ldp(X4, X5, X0, 0)           # h0, h1
        p.ldr(X6, X0, 16)              # h2
        p.ldp(X7, X8, X0, 24)          # r0, r1
        p.ldr(X9, X0, 40)              # s1 = r1 + (r1 >> 2)

        # h += (m0, m1, pad_hi)
        p.adds(X4, X4, X1)
        p.adcs(X5, X5, X2)
        p.adc(X6, X6, X3)

        # (t0=X10, t1=X11, t2=X12) = h * r mod (2^130 - 5)
        p.mul(X10, X4, X7)             # h0*r0 lo
        p.umulh(X11, X4, X7)           # h0*r0 hi
        p.mov_imm(X12, 0)

        p.mul(X13, X5, X9);   p.umulh(X14, X5, X9)   # h1*s1
        p.adds(X10, X10, X13); p.adcs(X11, X11, X14); p.adc(X12, X12, XZR)

        p.mul(X13, X4, X8);   p.umulh(X14, X4, X8)   # h0*r1 << 64
        p.adds(X11, X11, X13); p.adc(X12, X12, X14)

        p.mul(X13, X5, X7);   p.umulh(X14, X5, X7)   # h1*r0 << 64
        p.adds(X11, X11, X13); p.adc(X12, X12, X14)

        p.mul(X13, X6, X9)                           # h2*s1 << 64 (always < 2^64!)
        p.adds(X11, X11, X13); p.adc(X12, X12, XZR)

        p.mul(X13, X6, X7)                           # h2*r0 << 128
        p.add(X12, X12, X13)

        # Partial reduction: c = t2 >> 2, h2 = t2 & 3, h = (t0, t1, h2) + c * 5
        p.lsr_imm(X13, X12, 2)         # c
        p.and_imm(X6, X12, 3)          # h2
        p.add(X14, X13, X13, "lsl", 2) # c * 5
        p.adds(X4, X10, X14)
        p.adcs(X5, X11, XZR)
        p.adc(X6, X6, XZR)

        p.stp(X4, X5, X0, 0)
        p.str(X6, X0, 16)
        p.ret()

    # _poly1305_feed_padded(state_ptr=X0, buf=X1, len=X2)
    # Feeds 16-byte blocks (with zero-padding to 16-byte boundary as required by RFC 8439 AEAD!)
    with p.func("_poly1305_feed_padded"):
        p.prologue([X19, X20, X21], stack_bytes=16)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)

        p.label(".floop")
        p.cmp_imm(X21, 16); p.blo(".rem")
        # Copy 16 bytes cleanly (unaligned-safe!)
        p.ldp(X1, X2, X20, 0)
        p.mov(X0, X19); p.mov_imm(X3, 1); p.bl("_poly1305_block")
        p.add_imm(X20, X20, 16)
        p.sub_imm(X21, X21, 16)
        p.b(".floop")

        p.label(".rem")
        p.cbz(X21, ".done")
        # Zero 16B on stack, copy remaining X21 bytes (padded with 0s to 16B per RFC 8439 §2.8!), pad_hi=1
        p.stp(XZR, XZR, SP, 0)
        p.mov(X0, SP); p.mov(X1, X20); p.mov(X2, X21); p.bl("memcpy")
        p.ldp(X1, X2, SP, 0)
        p.mov(X0, X19); p.mov_imm(X3, 1); p.bl("_poly1305_block")

        p.label(".done")
        p.epilogue([X19, X20, X21], stack_bytes=16)

    # poly1305_aead_mac(otk32=X0, aad=X1, alen=X2, ct=X3, clen=X4, tag16=X5)
    # Computes RFC 8439 §2.8 AEAD Poly1305 tag: aad || pad16 || ct || pad16 || le64(alen) || le64(clen)
    with p.func("poly1305_aead_mac"):
        # Stack: [0..47] = poly state (h0,h1,h2,r0,r1,s1), [48..63] = s0,s1
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=64)
        p.mov(X19, X1); p.mov(X20, X2); p.mov(X21, X3); p.mov(X22, X4); p.mov(X23, X5)

        # Init h=0, clamped r, s1, and save pad s=(s0,s1)
        p.stp(XZR, XZR, SP, 0); p.str(XZR, SP, 16)
        p.ldp(X6, X7, X0, 0)           # r0, r1
        p.mov_imm(X8, 0x0FFFFFFC0FFFFFFF); p.and_(X6, X6, X8)
        p.mov_imm(X8, 0x0FFFFFFC0FFFFFFC); p.and_(X7, X7, X8)
        p.add(X9, X7, X7, "lsr", 2)    # s1 = r1 + (r1 >> 2)
        p.stp(X6, X7, SP, 24); p.str(X9, SP, 40)
        p.ldp(X6, X7, X0, 16); p.stp(X6, X7, SP, 48)  # s0, s1

        # Feed AAD (padded to 16B)
        p.mov(X0, SP); p.mov(X1, X19); p.mov(X2, X20); p.bl("_poly1305_feed_padded")
        # Feed CT (padded to 16B)
        p.mov(X0, SP); p.mov(X1, X21); p.mov(X2, X22); p.bl("_poly1305_feed_padded")
        # Feed lengths block: (alen, clen, pad_hi=1)
        p.mov(X0, SP); p.mov(X1, X20); p.mov(X2, X22); p.mov_imm(X3, 1); p.bl("_poly1305_block")

        # Finalize: full reduction mod (2^130 - 5), then + s mod 2^128
        p.ldp(X4, X5, SP, 0); p.ldr(X6, SP, 16)
        p.adds_imm(X7, X4, 5)
        p.adcs(X8, X5, XZR)
        p.adc(X9, X6, XZR)
        p.cmp_imm(X9, 4)
        p.csel(X4, X7, X4, "hs")
        p.csel(X5, X8, X5, "hs")
        p.ldp(X10, X11, SP, 48)        # s0, s1
        p.adds(X4, X4, X10)
        p.adc(X5, X5, X11)
        p.stp(X4, X5, X23, 0)

        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=64)

    # aead_chacha20_poly1305_seal(key32=X0, nonce12=X1, aad=X2, alen=X3, pt=X4, plen=X5, out_ct_tag=X6)
    with p.func("aead_chacha20_poly1305_seal"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=64)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(X23, X4); p.mov(X24, X5); p.mov(X25, X6)

        # 1. Generate Poly1305 one-time key (block counter 0) at [SP+0..63]
        p.mov(X0, X19); p.mov_imm(W1, 0); p.mov(X2, X20); p.mov(X3, SP)
        p.bl("chacha20_block")
        # 2. Encrypt plaintext with counter 1
        p.mov(X0, X19); p.mov_imm(W1, 1); p.mov(X2, X20)
        p.mov(X3, X23); p.mov(X4, X25); p.mov(X5, X24)
        p.bl("chacha20_xor")
        # 3. Compute Poly1305 tag over AAD + CT and append at out_ct_tag + plen
        p.mov(X0, SP); p.mov(X1, X21); p.mov(X2, X22)
        p.mov(X3, X25); p.mov(X4, X24); p.add(X5, X25, X24)
        p.bl("poly1305_aead_mac")

        p.epilogue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=64)

    # aead_chacha20_poly1305_open(key32=X0, nonce12=X1, aad=X2, alen=X3, ct=X4, clen_notag=X5, out_pt=X6) -> X0: 0=ok, -1=bad tag
    with p.func("aead_chacha20_poly1305_open"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=80)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(X23, X4); p.mov(X24, X5); p.mov(X25, X6)

        # 1. Poly1305 one-time key at [SP+0..63]
        p.mov(X0, X19); p.mov_imm(W1, 0); p.mov(X2, X20); p.mov(X3, SP)
        p.bl("chacha20_block")
        # 2. Compute expected tag at [SP+64..79]
        p.mov(X0, SP); p.mov(X1, X21); p.mov(X2, X22)
        p.mov(X3, X23); p.mov(X4, X24); p.add_imm(X5, SP, 64)
        p.bl("poly1305_aead_mac")
        # 3. Constant-time 16-byte tag compare against ct[clen..clen+15]
        p.add(X9, X23, X24)
        p.ldp(X0, X1, SP, 64)
        p.ldp(X2, X3, X9, 0)
        p.eor(X0, X0, X2); p.eor(X1, X1, X3); p.orr(X0, X0, X1)
        p.cbnz(X0, ".bad_tag")
        # 4. Decrypt CT -> out_pt with counter 1
        p.mov(X0, X19); p.mov_imm(W1, 1); p.mov(X2, X20)
        p.mov(X3, X23); p.mov(X4, X25); p.mov(X5, X24)
        p.bl("chacha20_xor")
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".bad_tag")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=80)

    # ==================================================================
    # 5. Pure Scalar ARMv8-A AES-128-GCM (FIPS 197 + NIST SP 800-38D)
    #    Enables RFC 8446 §9.1 mandatory TLS_AES_128_GCM_SHA256 (0x1301)!
    # ==================================================================
    def _gen_aes_sbox() -> bytes:
        def gmul(a: int, b: int) -> int:
            r = 0
            for _ in range(8):
                if b & 1:
                    r ^= a
                hi = a & 0x80
                a = (a << 1) & 0xFF
                if hi:
                    a ^= 0x1B
                b >>= 1
            return r
        out = bytearray(256)
        for x in range(256):
            inv = 0
            if x:
                for y in range(1, 256):
                    if gmul(x, y) == 1:
                        inv = y
                        break
            s = inv
            for k in (1, 2, 3, 4):
                s ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
            out[x] = s ^ 0x63
        return bytes(out)

    lbl_aes_sbox  = p.rodata(_gen_aes_sbox(), align=8, name="aes_sbox", dedup=False)
    lbl_aes_rcon  = p.rodata(bytes([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]), align=4, name="aes_rcon", dedup=False)
    lbl_aes_srows = p.rodata(bytes([0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]), align=4, name="aes_srows", dedup=False)

    # aes128_encrypt_block(key16=X0, in16=X1, out16=X2) — pure leaf FIPS 197 AES-128!
    # Safe when in16 == out16. Uses stack [0..15]=rk, [16..31]=st, [32..47]=tp.
    with p.func("aes128_encrypt_block"):
        p.sub_imm(SP, SP, 48)
        p.ldp(X7, X8, X0, 0); p.stp(X7, X8, SP, 0)       # rk = key
        p.ldp(X9, X10, X1, 0)
        p.eor(X9, X9, X7); p.eor(X10, X10, X8)
        p.stp(X9, X10, SP, 16)                           # st = in ^ rk

        p.adr(X3, lbl_aes_sbox)
        p.adr(X4, lbl_aes_rcon)
        p.adr(X5, lbl_aes_srows)
        p.mov_imm(W1, 0x11B)                             # GF(2^8) reduction poly for xtime
        p.mov_imm(X6, 0)                                 # rnd = 0..9

        p.label(".rnd_loop")
        # 1. Combined SubBytes + ShiftRows: tp[i] = sbox[st[srows[i]]]
        p.mov_imm(X7, 0)
        p.add_imm(X14, SP, 16)                           # &st[0]
        p.add_imm(X15, SP, 32)                           # &tp[0]
        p.label(".sub_loop")
        p.ldrb_reg(W8, X5, X7)
        p.ldrb_reg(W8, X14, X8)
        p.ldrb_reg(W8, X3, X8)
        p.strb_reg(W8, X15, X7)
        p.add_imm(X7, X7, 1)
        p.cmp_imm(X7, 16); p.blo(".sub_loop")

        # 2. MixColumns (rounds 0..8; round 9 skips directly to AddRoundKey)
        p.cmp_imm(X6, 9); p.bne(".mc_col")
        p.ldp(X7, X8, SP, 32); p.stp(X7, X8, SP, 16)
        p.b(".key_sched")

        p.label(".mc_col")
        p.ldrb(W8, X15, 0); p.ldrb(W9, X15, 1)
        p.ldrb(W10, X15, 2); p.ldrb(W11, X15, 3)
        p.add_imm(X15, X15, 4)
        p.eor(W12, W8, W9); p.eor(W12, W12, W10); p.eor(W12, W12, W11)  # t = s0^s1^s2^s3
        p.mov_imm(X0, 4)
        p.label(".mc_row")
        p.eor(W13, W8, W9)
        p.lsl_imm(W13, W13, 1)
        p.tst_imm(W13, 0x100)
        p.eor(W7, W13, W1)
        p.csel(W13, W7, W13, "ne")                       # xtime(s_cur ^ s_next)
        p.eor(W13, W13, W12)
        p.eor(W13, W13, W8)
        p.strb_post(W13, X14, 1)                         # st[c + row]
        p.mov(W7, W8); p.mov(W8, W9); p.mov(W9, W10); p.mov(W10, W11); p.mov(W11, W7)
        p.subs_imm(X0, X0, 1); p.bne(".mc_row")
        p.add_imm(X7, SP, 32)
        p.cmp(X14, X7); p.blo(".mc_col")

        # 3. On-the-fly AES-128 Key Schedule (rk <- next round key)
        p.label(".key_sched")
        p.ldrb(W8, SP, 13); p.ldrb_reg(W8, X3, X8); p.ldrb_reg(W9, X4, X6); p.eor(W8, W8, W9)
        p.ldrb(W9, SP, 0); p.eor(W8, W8, W9); p.strb(W8, SP, 0)
        p.ldrb(W8, SP, 14); p.ldrb_reg(W8, X3, X8); p.ldrb(W9, SP, 1); p.eor(W8, W8, W9); p.strb(W8, SP, 1)
        p.ldrb(W8, SP, 15); p.ldrb_reg(W8, X3, X8); p.ldrb(W9, SP, 2); p.eor(W8, W8, W9); p.strb(W8, SP, 2)
        p.ldrb(W8, SP, 12); p.ldrb_reg(W8, X3, X8); p.ldrb(W9, SP, 3); p.eor(W8, W8, W9); p.strb(W8, SP, 3)
        p.ldr(W8, SP, 0)
        p.ldr(W9, SP, 4);  p.eor(W8, W8, W9); p.str(W8, SP, 4)
        p.ldr(W9, SP, 8);  p.eor(W8, W8, W9); p.str(W8, SP, 8)
        p.ldr(W9, SP, 12); p.eor(W8, W8, W9); p.str(W8, SP, 12)

        # 4. AddRoundKey
        p.ldp(X7, X8, SP, 0)
        p.ldp(X9, X10, SP, 16)
        p.eor(X9, X9, X7); p.eor(X10, X10, X8)
        p.stp(X9, X10, SP, 16)
        p.add_imm(X6, X6, 1)
        p.cmp_imm(X6, 10); p.blo(".rnd_loop")

        p.stp(X9, X10, X2, 0)
        p.add_imm(SP, SP, 48)
        p.ret()

    # ghash_mul(x16=X0, h16=X1): x16 = x16 * h16 in GF(2^128) (NIST SP 800-38D Alg. 1)
    with p.func("ghash_mul"):
        p.ldp(X2, X3, X0, 0); p.rev(X2, X2); p.rev(X3, X3)   # X = (X2, X3) big-endian
        p.ldp(X4, X5, X1, 0); p.rev(X4, X4); p.rev(X5, X5)   # V = (X4, X5) big-endian
        p.mov_imm(X6, 0); p.mov_imm(X7, 0)                   # Z = (0, 0)
        p.movz(X11, 0xE100, 48)                              # R = 0xE1 << 56
        p.mov_imm(X8, 128)
        p.label(".gh_loop")
        p.tbz(X2, 63, ".gh_nox")
        p.eor(X6, X6, X4); p.eor(X7, X7, X5)
        p.label(".gh_nox")
        p.lsl_imm(X2, X2, 1)
        p.orr(X2, X2, X3, "lsr", 63)
        p.lsl_imm(X3, X3, 1)
        p.and_imm(X9, X5, 1)
        p.lsr_imm(X5, X5, 1)
        p.orr(X5, X5, X4, "lsl", 63)
        p.lsr_imm(X4, X4, 1)
        p.cbz(X9, ".gh_nor")
        p.eor(X4, X4, X11)
        p.label(".gh_nor")
        p.subs_imm(X8, X8, 1); p.bne(".gh_loop")
        p.rev(X6, X6); p.rev(X7, X7)
        p.stp(X6, X7, X0, 0)
        p.ret()

    # _ghash_update(acc16=X0, h16=X1, data=X2, len=X3)
    with p.func("_ghash_update"):
        p.prologue([X19, X20, X21, X22], stack_bytes=16)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.label(".gl")
        p.cmp_imm(X22, 16); p.blo(".grem")
        p.ldp(X4, X5, X19, 0); p.ldp(X6, X7, X21, 0)
        p.eor(X4, X4, X6); p.eor(X5, X5, X7); p.stp(X4, X5, X19, 0)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("ghash_mul")
        p.add_imm(X21, X21, 16); p.sub_imm(X22, X22, 16)
        p.b(".gl")
        p.label(".grem")
        p.cbz(X22, ".gdone")
        p.stp(XZR, XZR, SP, 0)
        p.mov(X0, SP); p.mov(X1, X21); p.mov(X2, X22); p.bl("memcpy")
        p.ldp(X4, X5, X19, 0); p.ldp(X6, X7, SP, 0)
        p.eor(X4, X4, X6); p.eor(X5, X5, X7); p.stp(X4, X5, X19, 0)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("ghash_mul")
        p.label(".gdone")
        p.epilogue([X19, X20, X21, X22], stack_bytes=16)

    # _aes128_gcm_ctr(key16=X0, nonce12=X1, inp=X2, out=X3, len=X4) — GCTR from J0+1 (ctr=2)
    with p.func("_aes128_gcm_ctr"):
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=32)
        p.mov(X19, X0); p.mov(X21, X2); p.mov(X22, X3); p.mov(X23, X4)
        p.ldr(W8, X1, 0); p.ldr(W9, X1, 4); p.ldr(W10, X1, 8)
        p.str(W8, SP, 0); p.str(W9, SP, 4); p.str(W10, SP, 8)
        p.mov_imm(W24, 2)
        p.label(".cloop")
        p.cbz(X23, ".cdone")
        p.rev(W8, W24); p.str(W8, SP, 12)
        p.mov(X0, X19); p.mov(X1, SP); p.add_imm(X2, SP, 16); p.bl("aes128_encrypt_block")
        p.mov_imm(X20, 16); p.cmp(X23, X20); p.csel(X20, X23, X20, "lo")
        p.add_imm(X11, SP, 16)
        p.mov_imm(X8, 0)
        p.label(".cxor")
        p.ldrb_reg(W9, X21, X8); p.ldrb_reg(W10, X11, X8)
        p.eor(W9, W9, W10); p.strb_reg(W9, X22, X8)
        p.add_imm(X8, X8, 1); p.cmp(X8, X20); p.blo(".cxor")
        p.add_imm(W24, W24, 1)
        p.add(X21, X21, X20); p.add(X22, X22, X20); p.sub(X23, X23, X20)
        p.b(".cloop")
        p.label(".cdone")
        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=32)

    # _aes128_gcm_tag(key16=X0, nonce12=X1, aad=X2, alen=X3, ct=X4, clen=X5, tag_out=X6)
    with p.func("_aes128_gcm_tag"):
        # Stack: [0..15]=H, [16..31]=S, [32..47]=J0/lens, [48..63]=E_K(J0)
        p.prologue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=64)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(X23, X4); p.mov(X24, X5); p.mov(X25, X6)

        p.stp(XZR, XZR, SP, 0); p.stp(XZR, XZR, SP, 16)
        p.mov(X0, X19); p.mov(X1, SP); p.mov(X2, SP); p.bl("aes128_encrypt_block")  # H = E_K(0)
        p.add_imm(X0, SP, 16); p.mov(X1, SP); p.mov(X2, X21); p.mov(X3, X22); p.bl("_ghash_update")
        p.add_imm(X0, SP, 16); p.mov(X1, SP); p.mov(X2, X23); p.mov(X3, X24); p.bl("_ghash_update")

        p.lsl_imm(X8, X22, 3); p.rev(X8, X8)
        p.lsl_imm(X9, X24, 3); p.rev(X9, X9)
        p.stp(X8, X9, SP, 32)
        p.add_imm(X0, SP, 16); p.mov(X1, SP); p.add_imm(X2, SP, 32); p.mov_imm(X3, 16); p.bl("_ghash_update")

        p.ldr(W8, X20, 0); p.ldr(W9, X20, 4); p.ldr(W10, X20, 8)
        p.str(W8, SP, 32); p.str(W9, SP, 36); p.str(W10, SP, 40)
        p.mov_imm(W8, 0x01000000); p.str(W8, SP, 44)     # J0 = nonce12 || 00000001
        p.mov(X0, X19); p.add_imm(X1, SP, 32); p.add_imm(X2, SP, 48); p.bl("aes128_encrypt_block")

        p.ldp(X0, X1, SP, 16); p.ldp(X2, X3, SP, 48)
        p.eor(X0, X0, X2); p.eor(X1, X1, X3)
        p.stp(X0, X1, X25, 0)
        p.epilogue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=64)

    # aead_aes128_gcm_seal(key16=X0, nonce12=X1, aad=X2, alen=X3, pt=X4, plen=X5, out_ct_tag=X6)
    with p.func("aead_aes128_gcm_seal"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(X23, X4); p.mov(X24, X5); p.mov(X25, X6)
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X23); p.mov(X3, X25); p.mov(X4, X24)
        p.bl("_aes128_gcm_ctr")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X22)
        p.mov(X4, X25); p.mov(X5, X24); p.add(X6, X25, X24)
        p.bl("_aes128_gcm_tag")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # aead_aes128_gcm_open(key16=X0, nonce12=X1, aad=X2, alen=X3, ct=X4, clen_notag=X5, out_pt=X6) -> X0: 0=ok, -1=bad
    with p.func("aead_aes128_gcm_open"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=16)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(X23, X4); p.mov(X24, X5); p.mov(X25, X6)
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X22)
        p.mov(X4, X23); p.mov(X5, X24); p.mov(X6, SP)
        p.bl("_aes128_gcm_tag")
        p.add(X9, X23, X24)
        p.ldp(X0, X1, SP, 0); p.ldp(X2, X3, X9, 0)
        p.eor(X0, X0, X2); p.eor(X1, X1, X3); p.orr(X0, X0, X1)
        p.cbnz(X0, ".bad_tag")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X23); p.mov(X3, X25); p.mov(X4, X24)
        p.bl("_aes128_gcm_ctr")
        p.mov_imm(X0, 0); p.b(".done")
        p.label(".bad_tag")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=16)
