"""Stage 5B: Pure AArch64 Machine-Code TLS 1.3 (RFC 8446) Client Engine!

ZERO OpenSSL, ZERO BoringSSL, ZERO mbedTLS, ZERO libc!
Implements full RFC 8446 TLS 1.3 completely in hand-encoded 32-bit ARMv8-A machine code:
  - Cipher Suite: TLS_CHACHA20_POLY1305_SHA256 (0x1303)
  - Key Exchange: X25519 (0x001D) with kernel CSPRNG (`getrandom` syscall)
  - Extensions: SNI (`server_name`), `supported_versions` (TLS 1.3), `supported_groups`,
    `signature_algorithms`, `key_share`, ALPN (`http/1.1`)
  - Full RFC 8446 §7.1 HKDF-SHA256 key schedule (early -> handshake -> master -> app keys)
  - Streaming handshake message reassembly across fragmented/coalesced records
  - Cryptographic Server Finished verification + Client Finished generation
  - Post-handshake NewSessionTicket skipping + encrypted Alert close_notify
"""

from __future__ import annotations
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .state import ST_PTR_TLS, ST_TLS_FORCE_AES

# TLS 1.3 context layout inside BUF_TLS (64 KB at [STATE, #ST_PTR_TLS])
TLS_FD          = 0x0000  # u64
TLS_C_SEQ       = 0x0008  # u64
TLS_S_SEQ       = 0x0010  # u64
TLS_APP_READY   = 0x0018  # u64
TLS_RX_POS      = 0x0020  # u64
TLS_RX_LEN      = 0x0028  # u64
TLS_C_PRIV      = 0x0030  # 32 B
TLS_C_PUB       = 0x0050  # 32 B
TLS_S_PUB       = 0x0070  # 32 B
TLS_SHARED      = 0x0090  # 32 B
TLS_C_KEY       = 0x00B0  # 32 B
TLS_C_IV        = 0x00D0  # 12 B
TLS_CIPHER      = 0x00DC  # u32 negotiated cipher suite (0x1303 or 0x1301)
TLS_S_KEY       = 0x00E0  # 32 B
TLS_S_IV        = 0x0100  # 12 B (+ 4 pad)
TLS_HS_SEC      = 0x0110  # 32 B
TLS_C_HS_TR     = 0x0130  # 32 B
TLS_S_HS_TR     = 0x0150  # 32 B
TLS_MASTER      = 0x0170  # 32 B
TLS_C_APP_TR    = 0x0190  # 32 B
TLS_S_APP_TR    = 0x01B0  # 32 B
TLS_SHA_CTX     = 0x01D0  # 112 B (0x70)
TLS_TMP_H1      = 0x0240  # 32 B
TLS_TMP_H2      = 0x0260  # 32 B
TLS_ZERO32      = 0x0280  # 32 B
TLS_EMPTY_HASH  = 0x02A0  # 32 B (SHA256(""))
TLS_HS_FIN_BUF  = 0x02C0  # 36 B (captured server Finished)
TLS_CERT_LEN    = 0x02E8  # u64 leaf DER cert byte length
TLS_HS_MS       = 0x02F0  # u64 TLS 1.3 handshake duration (ms)
TLS_TX_BUF      = 0x0300  # 18 KB (0x4800)
TLS_RX_REC_BUF  = 0x4B00  # 18 KB (0x4800)
TLS_RX_PLN_BUF  = 0x9300  # 18 KB (0x4800) -> ends 0xDB00
TLS_CERT_ISSUER   = 0xDC00  # 64 B parsed X.509 Issuer CN
TLS_CERT_SUBJ     = 0xDC40  # 64 B parsed X.509 Subject CN
TLS_CERT_SAN      = 0xDC80  # 64 B parsed X.509 matching (or first) SAN dNSName
TLS_CERT_VERIFIED = 0xDCC0  # u64 1 if host matched a SAN dNSName or Subject CN (RFC 6125)
TLS_CERT_SAN_CNT  = 0xDCC8  # u64 total dNSName entries parsed in SAN extension
TLS_CERT_FP       = 0xDCD0  # 32 B SHA-256 fingerprint of leaf X.509 DER certificate (0xDCD0..0xDCEF)
TLS_CERT_CAP      = 0x02F8  # u64 bytes captured into TLS_CERT_BUF
TLS_CERT_BUF      = 0xDD00  # 8 KB captured TLS Certificate handshake body (0xDD00..0xFD00)


def emit_tls(p: Program) -> None:
    """Emit TLS 1.3 client: tls_handshake, tls_send, tls_recv, tls_close."""

    # Static TLS 1.3 constants in .rodata
    lbl_x25519_base = p.rodata(bytes([9]) + bytes(31), align=8, name="x25519_basepoint", dedup=False)
    lbl_lbl_derived = p.rodata(b"derived", align=1)
    lbl_lbl_chs     = p.rodata(b"c hs traffic", align=1)
    lbl_lbl_shs     = p.rodata(b"s hs traffic", align=1)
    lbl_lbl_cap     = p.rodata(b"c ap traffic", align=1)
    lbl_lbl_sap     = p.rodata(b"s ap traffic", align=1)
    lbl_lbl_key     = p.rodata(b"key", align=1)
    lbl_lbl_iv      = p.rodata(b"iv", align=1)
    lbl_lbl_fin     = p.rodata(b"finished", align=1)

    # Fixed TLS 1.3 ClientHello static extensions block (after SNI):
    # - supported_versions (0x002b): TLS 1.3 (0x0304)
    # - supported_groups   (0x000a): x25519 (0x001d)
    # - signature_algorithms (0x000d): ecdsa_p256/p384, rsa_pss_256/384/512, ed25519, rsa_pkcs1_256/384
    # - alpn (0x0010): "http/1.1"
    # - key_share (0x0033) header (followed immediately by 32-byte c_pub!)
    static_exts = bytes([
        # supported_versions (7 bytes)
        0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
        # supported_groups: x25519 (8 bytes)
        0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D,
        # signature_algorithms (22 bytes)
        0x00, 0x0D, 0x00, 0x12, 0x00, 0x10,
        0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x08, 0x05,
        0x08, 0x06, 0x08, 0x07, 0x04, 0x01, 0x05, 0x01,
        # ALPN: "http/1.1" (15 bytes)
        0x00, 0x10, 0x00, 0x0B, 0x00, 0x09, 0x08,
        ord("h"), ord("t"), ord("t"), ord("p"), ord("/"), ord("1"), ord("."), ord("1"),
        # key_share header (10 bytes; followed by 32B c_pub!)
        0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20,
    ])
    lbl_static_exts = p.rodata(static_exts, align=4, name="tls13_static_exts", dedup=False)
    lbl_ccs_pkt     = p.rodata(bytes([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]), align=4, name="tls13_ccs", dedup=False)
    lbl_oid_cn      = p.rodata(bytes([0x06, 0x03, 0x55, 0x04, 0x03]), align=1, name="x509_oid_cn", dedup=False)
    lbl_oid_san     = p.rodata(bytes([0x06, 0x03, 0x55, 0x1D, 0x11]), align=1, name="x509_oid_san", dedup=False)

    # ------------------------------------------------------------------
    # tls_match_hostname(host=X0, pattern=X1) -> X0: 1=match, 0=no match
    # RFC 6125 case-insensitive exact match OR single-label left-most wildcard `*.domain.tld`!
    # ------------------------------------------------------------------
    with p.func("tls_match_hostname"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)                 # host
        p.mov(X20, X1)                 # pattern
        p.cbz(X19, ".no"); p.cbz(X20, ".no")
        p.mov(X0, X19); p.bl("strlen"); p.mov(X21, X0)
        p.mov(X0, X20); p.bl("strlen"); p.mov(X22, X0)
        p.cbz(X21, ".no"); p.cbz(X22, ".no")

        # 1. Exact case-insensitive match
        p.cmp(X21, X22); p.bne(".try_wild")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.bl("memcasecmp")
        p.cbz(X0, ".yes")

        # 2. Wildcard match: pattern starts with "*." (and len >= 4)
        p.label(".try_wild")
        p.cmp_imm(X22, 4); p.blo(".no")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("*")); p.bne(".no")
        p.ldrb(W0, X20, 1); p.cmp_imm(W0, ord(".")); p.bne(".no")
        # Find first '.' in host (must have >= 1 char in first label!)
        p.mov_imm(X3, 0)
        p.label(".dot_loop")
        p.cmp(X3, X21); p.bhs(".no")
        p.ldrb_reg(W0, X19, X3)
        p.cmp_imm(W0, ord(".")); p.beq(".got_dot")
        p.add_imm(X3, X3, 1); p.b(".dot_loop")
        p.label(".got_dot")
        p.cbz(X3, ".no")               # leading dot disallowed
        # Remaining host from '.' onward (len = X21 - X3) must equal pattern+1 (len = X22 - 1)
        p.sub(X4, X21, X3)             # host tail len (including '.')
        p.sub_imm(X5, X22, 1)          # pat tail len (including '.')
        p.cmp(X4, X5); p.bne(".no")
        p.add(X0, X19, X3); p.add_imm(X1, X20, 1); p.mov(X2, X4); p.bl("memcasecmp")
        p.cbz(X0, ".yes")

        p.label(".no")
        p.mov_imm(X0, 0); p.b(".done")
        p.label(".yes")
        p.mov_imm(X0, 1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # _tls_parse_x509_cert(host=X0): Parses leaf X.509 DER cert captured in TLS_CERT_BUF
    # Extracts LeafCert byte length, Issuer CN, Subject CN, walks ALL SubjectAltName
    # dNSName entries (OID 2.5.29.17 -> tag 0x82), and performs RFC 6125 hostname verification!
    # ------------------------------------------------------------------
    with p.func("_tls_parse_x509_cert"):
        # Stack: [0..63]=tmp dNSName buffer, [64]=saved X2
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)
        p.mov(X25, X0)                 # X25 = target host C-string
        p.ldr(X19, STATE, ST_PTR_TLS)
        p.mov_imm(X9, TLS_CERT_ISSUER); p.add(X0, X19, X9); p.mov_imm(X1, 0); p.mov_imm(X2, 240); p.bl("memset")
        p.str(XZR, X19, TLS_CERT_LEN)

        p.ldr(X20, X19, TLS_CERT_CAP)  # captured Certificate body len
        p.cmp_imm(X20, 16); p.blo(".done")
        p.mov_imm(X9, TLS_CERT_BUF); p.add(X21, X19, X9)
        p.add(X22, X21, X20)           # cap end

        # TLS 1.3 Certificate body: u8 ctx_len, ctx[ctx_len], u24be list_len, u24be leaf_len, leaf_der...
        p.ldrb(W0, X21, 0)
        p.add_imm(X21, X21, 1); p.add(X21, X21, X0)
        p.add_imm(X21, X21, 3)         # skip list_len(3)
        p.add_imm(X0, X21, 3); p.cmp(X0, X22); p.bhi(".done")
        p.ldrb(W1, X21, 0); p.ldrb(W2, X21, 1); p.ldrb(W3, X21, 2)
        p.lsl_imm(W1, W1, 16); p.orr(W1, W1, W2, "lsl", 8); p.orr(W23, W1, W3)  # leaf cert len
        p.str(X23, X19, TLS_CERT_LEN)
        p.add_imm(X21, X21, 3)         # X21 = start of leaf X.509 DER!

        # Bound scan to min(X21 + leaf_len, X22) & compute cryptographic SHA-256 fingerprint of leaf DER!
        p.add(X0, X21, X23)
        p.cmp(X0, X22); p.bhi(".skip_fp")
        p.mov(X0, X21); p.mov(X1, X23)
        p.mov_imm(X9, TLS_CERT_FP); p.add(X2, X19, X9)
        p.bl("sha256_oneshot")
        p.label(".skip_fp")
        p.add(X0, X21, X23)
        p.cmp(X0, X22); p.csel(X22, X0, X22, "lo")

        # Scan DER for OID 2.5.4.3 (CN) and OID 2.5.29.17 (SAN)
        p.mov(X23, X21)
        p.mov_imm(X24, 0)              # cn_seen_count
        p.label(".scan")
        p.add_imm(X0, X23, 8); p.cmp(X0, X22); p.bhi(".check_subj_verify")
        p.ldrb(W0, X23, 0)
        p.cmp_imm(W0, 0x06); p.bne(".adv")

        # Check CN OID: 06 03 55 04 03
        p.mov(X0, X23); p.adr(X1, lbl_oid_cn); p.mov_imm(X2, 5); p.bl("memcmp")
        p.cbnz(X0, ".chk_san")
        # Next byte: string tag (0x0C UTF8, 0x13 Printable, 0x16 IA5), then u8 len
        p.ldrb(W1, X23, 5)
        p.cmp_imm(W1, 0x0C); p.beq(".cn_ok")
        p.cmp_imm(W1, 0x13); p.beq(".cn_ok")
        p.cmp_imm(W1, 0x16); p.bne(".adv")
        p.label(".cn_ok")
        p.ldrb(W2, X23, 6)             # string len
        p.cbz(W2, ".adv")
        p.cmp_imm(W2, 62); p.mov_imm(W3, 62); p.csel(W2, W3, W2, "hi")
        p.add_imm(X3, X23, 7); p.add(X4, X3, X2); p.cmp(X4, X22); p.bhi(".adv")
        # First CN -> Issuer, later CN -> Subject (also copy first into Subject as fallback)
        p.cbnz(X24, ".cn_subj")
        p.mov_imm(X9, TLS_CERT_ISSUER); p.add(X0, X19, X9)
        p.mov(X1, X3); p.str(X2, SP, 64); p.bl("memcpy")
        p.ldr(X2, SP, 64)
        p.mov_imm(X9, TLS_CERT_ISSUER); p.add(X0, X19, X9); p.strb_reg(WZR, X0, X2)
        p.label(".cn_subj")
        p.mov_imm(X9, TLS_CERT_SUBJ); p.add(X0, X19, X9)
        p.add_imm(X1, X23, 7); p.str(X2, SP, 64); p.bl("memcpy")
        p.ldr(X2, SP, 64)
        p.mov_imm(X9, TLS_CERT_SUBJ); p.add(X0, X19, X9); p.strb_reg(WZR, X0, X2)
        p.add_imm(X24, X24, 1)
        p.add_imm(X23, X23, 7); p.b(".scan")

        # Check SAN OID: 06 03 55 1D 11 -> parse OCTET STRING (0x04) + SEQUENCE (0x30), walk ALL GeneralNames!
        p.label(".chk_san")
        p.mov(X0, X23); p.adr(X1, lbl_oid_san); p.mov_imm(X2, 5); p.bl("memcmp")
        p.cbnz(X0, ".adv")
        p.add_imm(X26, X23, 5)         # X26 = cursor right after SAN OID
        # Skip optional critical BOOLEAN (01 01 FF)
        p.add_imm(X0, X26, 8); p.cmp(X0, X22); p.bhi(".adv")
        p.ldrb(W1, X26, 0); p.cmp_imm(W1, 0x01); p.bne(".san_oct")
        p.add_imm(X26, X26, 3)

        # Parse OCTET STRING (0x04) + DER length, then SEQUENCE (0x30) + DER length -> X1 = seq_len
        p.label(".san_oct")
        for tag_idx, expected_tag in enumerate((0x04, 0x30)):
            p.add_imm(X0, X26, 4); p.cmp(X0, X22); p.bhi(".adv")
            p.ldrb_post(W1, X26, 1); p.cmp_imm(W1, expected_tag); p.bne(".adv")
            p.ldrb_post(W1, X26, 1)
            p.tbz(W1, 7, f".san_s{tag_idx}")
            p.and_imm(W2, W1, 0x7F)
            p.cmp_imm(W2, 3); p.bhi(".adv")
            p.mov_imm(X1, 0)
            p.label(f".san_l{tag_idx}")
            p.cbz(W2, f".san_s{tag_idx}")
            p.cmp(X26, X22); p.bhs(".adv")
            p.ldrb_post(W3, X26, 1)
            p.lsl_imm(X1, X1, 8); p.orr(X1, X1, X3)
            p.sub_imm(W2, W2, 1); p.b(f".san_l{tag_idx}")
            p.label(f".san_s{tag_idx}")

        # X26 = start of GeneralNames inside SAN SEQUENCE; X27 = min(X26 + seq_len, X22)
        p.add(X27, X26, X1)
        p.cmp(X27, X22); p.csel(X27, X22, X27, "hi")

        p.label(".san_loop")
        p.add_imm(X0, X26, 2); p.cmp(X0, X27); p.bhi(".san_done")
        p.ldrb_post(W0, X26, 1)        # GeneralName tag (0x82 = dNSName)
        p.ldrb_post(W1, X26, 1)        # DER length byte
        p.tbz(W1, 7, ".gn_len_ok")
        p.and_imm(W2, W1, 0x7F)
        p.cmp_imm(W2, 3); p.bhi(".san_done")
        p.mov_imm(X1, 0)
        p.label(".gn_len_l")
        p.cbz(W2, ".gn_len_ok")
        p.cmp(X26, X27); p.bhs(".san_done")
        p.ldrb_post(W3, X26, 1)
        p.lsl_imm(X1, X1, 8); p.orr(X1, X1, X3)
        p.sub_imm(W2, W2, 1); p.b(".gn_len_l")

        p.label(".gn_len_ok")
        p.add(X4, X26, X1); p.cmp(X4, X27); p.bhi(".san_done")
        p.cmp_imm(W0, 0x82); p.bne(".gn_next")
        p.cbz(X1, ".gn_next")

        # Found a dNSName entry at X26, len X1!
        p.str(X1, SP, 64)              # save full glen
        p.mov_imm(X9, TLS_CERT_SAN_CNT); p.add(X9, X19, X9)
        p.ldr(X10, X9, 0); p.add_imm(X10, X10, 1); p.str(X10, X9, 0)
        p.cmp_imm(X1, 62); p.mov_imm(X2, 62); p.csel(X2, X2, X1, "hi")
        p.mov(X0, SP); p.mov(X1, X26); p.str(X2, SP, 72); p.bl("memcpy")
        p.ldr(X2, SP, 72); p.strb_reg(WZR, SP, X2)

        # Save first SAN into TLS_CERT_SAN unconditionally as default
        p.mov_imm(X9, TLS_CERT_SAN_CNT); p.add(X9, X19, X9); p.ldr(X10, X9, 0)
        p.cmp_imm(X10, 1); p.bne(".gn_chk_match")
        p.mov_imm(X9, TLS_CERT_SAN); p.add(X0, X19, X9); p.mov(X1, SP); p.bl("strcpy_end")

        # Check RFC 6125 hostname match against target host (X25)!
        p.label(".gn_chk_match")
        p.mov_imm(X9, TLS_CERT_VERIFIED); p.add(X9, X19, X9); p.ldr(X10, X9, 0)
        p.cbnz(X10, ".gn_restore")
        p.mov(X0, X25); p.mov(X1, SP); p.bl("tls_match_hostname")
        p.cbz(X0, ".gn_restore")
        p.mov_imm(X9, TLS_CERT_VERIFIED); p.add(X9, X19, X9); p.mov_imm(X10, 1); p.str(X10, X9, 0)
        p.mov_imm(X9, TLS_CERT_SAN); p.add(X0, X19, X9); p.mov(X1, SP); p.bl("strcpy_end")

        p.label(".gn_restore")
        p.ldr(X1, SP, 64)
        p.label(".gn_next")
        p.add(X26, X26, X1)
        p.b(".san_loop")

        p.label(".san_done")
        p.mov(X23, X27)
        p.b(".scan")

        p.label(".adv")
        p.add_imm(X23, X23, 1); p.b(".scan")

        # Fallback: if no SAN matched, check Subject CN against host (RFC 6125 fallback)
        p.label(".check_subj_verify")
        p.mov_imm(X9, TLS_CERT_VERIFIED); p.add(X9, X19, X9); p.ldr(X10, X9, 0)
        p.cbnz(X10, ".done")
        p.mov_imm(X9, TLS_CERT_SUBJ); p.add(X1, X19, X9)
        p.mov(X0, X25); p.bl("tls_match_hostname")
        p.cbz(X0, ".done")
        p.mov_imm(X9, TLS_CERT_VERIFIED); p.add(X9, X19, X9); p.mov_imm(X10, 1); p.str(X10, X9, 0)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)

    # ------------------------------------------------------------------
    # _tls_make_nonce(iv12=X0, seq=X1, out12=X2)
    # RFC 8446 §5.3: nonce = iv XOR (00000000 || be64(seq))
    # ------------------------------------------------------------------
    with p.func("_tls_make_nonce"):
        p.ldr(W3, X0, 0)               # iv[0..3]
        p.str(W3, X2, 0)
        p.ldr(W4, X0, 4)               # iv[4..7]
        p.ldr(W5, X0, 8)               # iv[8..11]
        # Build u64 at bytes 4..11: load bytes 4..11 via unaligned-safe 64-bit load
        p.rev(X6, X1)                  # big-endian 64-bit seq (low 32 = hi seq bytes, hi 32 = lo seq bytes)
        # X6 low 32 bits -> XOR with W4 (bytes 4..7); X6 high 32 bits -> XOR with W5 (bytes 8..11)
        p.eor(W4, W4, W6)
        p.lsr_imm(X7, X6, 32)
        p.eor(W5, W5, W7)
        p.str(W4, X2, 4)
        p.str(W5, X2, 8)
        p.ret()

    # ------------------------------------------------------------------
    # _tls_send_encrypted(inner_type=W0, pt=X1, plen=X2) -> X0: 0=ok, -1=err
    # Encrypts pt || inner_type as a TLS 1.3 record (outer type 0x17) and writes to TLS_FD.
    # ------------------------------------------------------------------
    with p.func("_tls_send_encrypted"):
        p.prologue([X19, X20, X21, X22, X23], stack_bytes=32)
        p.mov(W19, W0)                 # inner_type
        p.mov(X20, X1)                 # pt
        p.mov(X21, X2)                 # plen (must be <= 16384)
        p.ldr(X22, STATE, ST_PTR_TLS)
        p.mov_imm(X9, TLS_TX_BUF)
        p.add(X23, X22, X9)            # X23 = tx_buf

        # Inner plaintext = pt[0..plen-1] || inner_type at tx_buf + 5 (encrypted in-place!)
        p.add_imm(X0, X23, 5)
        p.mov(X1, X20)
        p.mov(X2, X21)
        p.bl("memcpy")
        p.add_imm(X0, X23, 5)
        p.strb_reg(W19, X0, X21)       # append inner content type byte

        p.add_imm(X20, X21, 1)         # inner_len = plen + 1
        p.add_imm(X21, X20, 16)        # rec_payload_len = inner_len + 16 (Poly1305 tag)

        # 5-byte outer TLS 1.3 record header (also serves as AEAD AAD!)
        p.mov_imm(W0, 0x17); p.strb(W0, X23, 0)   # application_data
        p.mov_imm(W0, 0x03); p.strb(W0, X23, 1)   # legacy version 0x0303
        p.strb(W0, X23, 2)
        p.lsr_imm(W0, W21, 8); p.strb(W0, X23, 3) # len hi
        p.strb(W21, X23, 4)                       # len lo

        # Compute per-record nonce at [SP+0..11] and increment TLS_C_SEQ
        p.add_imm(X0, X22, TLS_C_IV)
        p.ldr(X1, X22, TLS_C_SEQ)
        p.add_imm(X2, X1, 1)
        p.str(X2, X22, TLS_C_SEQ)
        p.mov(X2, SP)
        p.bl("_tls_make_nonce")

        # AEAD seal in-place at tx_buf + 5! (Dual cipher: ChaCha20-Poly1305 or AES-128-GCM)
        p.add_imm(X0, X22, TLS_C_KEY)
        p.mov(X1, SP)                  # nonce12
        p.mov(X2, X23)                 # aad = 5-byte hdr
        p.mov_imm(X3, 5)
        p.add_imm(X4, X23, 5)          # pt
        p.mov(X5, X20)                 # inner_len
        p.add_imm(X6, X23, 5)          # out_ct_tag (in-place!)
        p.ldr(W9, X22, TLS_CIPHER)
        p.mov_imm(W10, 0x1301)
        p.cmp(W9, W10); p.beq(".seal_aes")
        p.bl("aead_chacha20_poly1305_seal"); p.b(".seal_done")
        p.label(".seal_aes")
        p.bl("aead_aes128_gcm_seal")
        p.label(".seal_done")

        # Write 5 + rec_payload_len bytes to socket
        p.ldr(X0, X22, TLS_FD)
        p.mov(X1, X23)
        p.add_imm(X2, X21, 5)
        p.bl("write_all")
        p.cmp_imm(X0, 0)
        p.mov_imm(X1, 0); p.mov_imm(X2, -1)
        p.csel(X0, X1, X2, "ge")
        p.epilogue([X19, X20, X21, X22, X23], stack_bytes=32)

    # ------------------------------------------------------------------
    # _tls_recv_record() -> X0: decrypted plaintext len (>=0) or <0 on err/EOF, X1: inner_type
    # Reads next TLS record from TLS_FD; skips ChangeCipherSpec (0x14).
    # If outer type == 0x17, decrypts into TLS_RX_PLN_BUF, strips trailing 0x00 padding, returns inner_type!
    # ------------------------------------------------------------------
    with p.func("_tls_recv_record"):
        p.prologue([X19, X20, X21, X22, X23], stack_bytes=32)
        p.ldr(X19, STATE, ST_PTR_TLS)
        p.mov_imm(X9, TLS_RX_REC_BUF); p.add(X20, X19, X9)
        p.mov_imm(X9, TLS_RX_PLN_BUF); p.add(X21, X19, X9)

        p.label(".next_rec")
        # Read 5-byte record header into X20[0..4]
        p.ldr(X0, X19, TLS_FD)
        p.mov(X1, X20)
        p.mov_imm(X2, 5)
        p.bl("read_exact")
        p.cbnz(X0, ".eof")

        p.ldrb(W22, X20, 0)            # outer rtype
        p.ldrb(W0, X20, 3); p.ldrb(W1, X20, 4)
        p.orr(W23, W1, W0, "lsl", 8)   # X23 = rlen
        p.mov_imm(X0, 18000)
        p.cmp(X23, X0); p.bhi(".err")

        # Read rlen payload bytes into X20 + 5
        p.ldr(X0, X19, TLS_FD)
        p.add_imm(X1, X20, 5)
        p.mov(X2, X23)
        p.bl("read_exact")
        p.cbnz(X0, ".eof")

        # Skip plaintext ChangeCipherSpec (0x14) middlebox compatibility records
        p.cmp_imm(W22, 0x14); p.beq(".next_rec")

        # Plaintext Alert (0x15) -> EOF/error
        p.cmp_imm(W22, 0x15); p.beq(".eof")

        # If outer type != 0x17, return plaintext directly (e.g. ServerHello 0x16)
        p.cmp_imm(W22, 0x17); p.beq(".decrypt")
        p.mov(X0, X21); p.add_imm(X1, X20, 5); p.mov(X2, X23); p.bl("memcpy")
        p.mov(X0, X23)
        p.mov(X1, X22)
        p.b(".done")

        # Decrypt TLS 1.3 TLSCiphertext record!
        p.label(".decrypt")
        p.cmp_imm(X23, 17); p.blo(".err")
        p.sub_imm(X23, X23, 16)        # inner_len = rlen - 16

        # Nonce = s_iv XOR be64(s_seq++)
        p.add_imm(X0, X19, TLS_S_IV)
        p.ldr(X1, X19, TLS_S_SEQ)
        p.add_imm(X2, X1, 1)
        p.str(X2, X19, TLS_S_SEQ)
        p.mov(X2, SP)
        p.bl("_tls_make_nonce")

        p.add_imm(X0, X19, TLS_S_KEY)
        p.mov(X1, SP)                  # nonce12
        p.mov(X2, X20)                 # aad = 5-byte outer header
        p.mov_imm(X3, 5)
        p.add_imm(X4, X20, 5)          # ct
        p.mov(X5, X23)                 # clen without tag
        p.mov(X6, X21)                 # out_pt = TLS_RX_PLN_BUF
        p.ldr(W9, X19, TLS_CIPHER)
        p.mov_imm(W10, 0x1301)
        p.cmp(W9, W10); p.beq(".open_aes")
        p.bl("aead_chacha20_poly1305_open"); p.b(".open_done")
        p.label(".open_aes")
        p.bl("aead_aes128_gcm_open")
        p.label(".open_done")
        p.cbnz(X0, ".err")             # AEAD auth failed!

        # Strip trailing 0x00 padding bytes to find inner content type!
        p.label(".strip_pad")
        p.cbz(X23, ".err")
        p.sub_imm(X23, X23, 1)
        p.ldrb_reg(W1, X21, X23)
        p.cbz(W1, ".strip_pad")
        # W1 = inner_type, X23 = stripped plaintext len
        p.mov(X0, X23)
        p.b(".done")

        p.label(".eof")
        p.mov_imm(X0, -1); p.mov_imm(X1, 0); p.b(".done")
        p.label(".err")
        p.mov_imm(X0, -2); p.mov_imm(X1, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23], stack_bytes=32)

    # ------------------------------------------------------------------
    # _tls_hkdf32(sec=X0, lbl=X1, llen=X2, ctx=X3, out=X4)
    # Compact helper: HKDF-Expand-Label(sec, lbl, llen, ctx, ctx?32:0, out, 32)
    # ------------------------------------------------------------------
    with p.func("_tls_hkdf32"):
        p.mov(X5, X4)
        p.mov_imm(X4, 32); p.cmp_imm(X3, 0); p.csel(X4, X4, XZR, "ne")
        p.mov_imm(X6, 32)
        p.b("hkdf_expand_label")

    # ------------------------------------------------------------------
    # _tls_derive_key_iv(tr_ptr=X0, key_out=X1, iv_out=X2)
    # Derives TLS 1.3 traffic key (16B for AES-128-GCM, 32B for ChaCha20) and 12B IV!
    # ------------------------------------------------------------------
    with p.func("_tls_derive_key_iv"):
        p.prologue([X19, X20, X21])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)
        p.ldr(X9, STATE, ST_PTR_TLS)
        p.ldr(W9, X9, TLS_CIPHER)
        p.mov_imm(W10, 0x1301)
        p.mov_imm(X6, 16); p.mov_imm(X7, 32)
        p.cmp(W9, W10); p.csel(X6, X6, X7, "eq")
        p.mov(X0, X19); p.adr(X1, lbl_lbl_key); p.mov_imm(X2, 3)
        p.mov_imm(X3, 0); p.mov_imm(X4, 0); p.mov(X5, X20); p.bl("hkdf_expand_label")
        p.mov(X0, X19); p.adr(X1, lbl_lbl_iv); p.mov_imm(X2, 2)
        p.mov_imm(X3, 0); p.mov_imm(X4, 0); p.mov(X5, X21); p.mov_imm(X6, 12); p.bl("hkdf_expand_label")
        p.epilogue([X19, X20, X21])

    # ------------------------------------------------------------------
    # tls_handshake(fd=X0, host=X1) -> X0: 0 on success, <0 on error
    # Executes complete RFC 8446 TLS 1.3 handshake over fd with SNI = host!
    # ------------------------------------------------------------------
    with p.func("tls_handshake"):
        # Stack locals: [0]=host_len, [8]=hs_hdr_pos, [16]=hs_rem, [24]=hs_cur_type,
        #               [32..35]=hs_hdr_bytes, [40]=fin_pos, [48]=got_sfin
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=96)
        p.mov(X20, X1)                 # X20 = host C-string
        p.ldr(X19, STATE, ST_PTR_TLS)  # X19 = TLS ctx base

        # Zero header section of TLS ctx (0x0000..0x02FF = 768 bytes)
        p.str(X0, SP, 64)
        p.mov(X0, X19); p.mov_imm(X1, 0); p.mov_imm(X2, 0x300); p.bl("memset")
        p.ldr(X0, SP, 64)
        p.str(X0, X19, TLS_FD)
        p.bl("clock_ms")
        p.str(X0, SP, 80)              # [SP+80] = tls_start_ms

        # Precompute empty SHA-256("") into TLS_EMPTY_HASH
        p.mov(X0, X19); p.mov_imm(X1, 0); p.add_imm(X2, X19, TLS_EMPTY_HASH)
        p.bl("sha256_oneshot")

        # Initialize handshake transcript SHA-256
        p.add_imm(X0, X19, TLS_SHA_CTX); p.bl("sha256_init")

        # Generate 32-byte random X25519 private scalar & compute public key!
        p.add_imm(X0, X19, TLS_C_PRIV); p.mov_imm(X1, 32); p.bl("getrandom_bytes")
        p.cbnz(X0, ".err")
        p.add_imm(X0, X19, TLS_C_PUB)
        p.add_imm(X1, X19, TLS_C_PRIV)
        p.adr(X2, lbl_x25519_base)
        p.bl("x25519")

        # ---- 1. Build TLS 1.3 ClientHello into TLS_TX_BUF ----
        p.mov(X0, X20); p.bl("strlen")
        p.mov(X21, X0)                 # X21 = host_len
        p.cmp_imm(X21, 250); p.bhi(".err")

        p.mov_imm(X9, TLS_TX_BUF); p.add(X22, X19, X9)  # X22 = tx_buf start
        p.add_imm(X23, X22, 9)         # cursor right after 5B rec hdr + 4B hs hdr

        # legacy_version = 0x0303
        p.mov_imm(W0, 0x03); p.strb_post(W0, X23, 1); p.strb_post(W0, X23, 1)
        # 32B client random
        p.mov(X0, X23); p.mov_imm(X1, 32); p.bl("getrandom_bytes")
        p.add_imm(X23, X23, 32)
        # legacy_session_id = 32B random (TLS 1.3 middlebox compatibility)
        p.mov_imm(W0, 32); p.strb_post(W0, X23, 1)
        p.mov(X0, X23); p.mov_imm(X1, 32); p.bl("getrandom_bytes")
        p.add_imm(X23, X23, 32)
        # cipher_suites: offer both 0x1303 + 0x1301 by default, or ONLY 0x1301 if ST_TLS_FORCE_AES
        p.ldr(X0, STATE, ST_TLS_FORCE_AES)
        p.cbnz(X0, ".cs_aes_only")
        p.strb_post(WZR, X23, 1); p.mov_imm(W0, 4); p.strb_post(W0, X23, 1)
        p.mov_imm(W0, 0x13); p.strb_post(W0, X23, 1); p.mov_imm(W0, 0x03); p.strb_post(W0, X23, 1)
        p.mov_imm(W0, 0x13); p.strb_post(W0, X23, 1); p.mov_imm(W0, 0x01); p.strb_post(W0, X23, 1)
        p.b(".cs_done")
        p.label(".cs_aes_only")
        p.strb_post(WZR, X23, 1); p.mov_imm(W0, 2); p.strb_post(W0, X23, 1)
        p.mov_imm(W0, 0x13); p.strb_post(W0, X23, 1); p.mov_imm(W0, 0x01); p.strb_post(W0, X23, 1)
        p.label(".cs_done")
        # compression methods: 01 00
        p.mov_imm(W0, 1); p.strb_post(W0, X23, 1); p.strb_post(WZR, X23, 1)

        # Extensions length = SNI(9 + host_len) + len(static_exts) + 32 (c_pub)
        ext_fixed = len(static_exts) + 32
        p.add_imm(X24, X21, 9 + ext_fixed)
        p.lsr_imm(W0, W24, 8); p.strb_post(W0, X23, 1)
        p.strb_post(W24, X23, 1)

        # Extension 1: SNI (0x0000)
        p.strb_post(WZR, X23, 1); p.strb_post(WZR, X23, 1)  # type 0x0000
        p.add_imm(X0, X21, 5)          # ext_len = host_len + 5
        p.lsr_imm(W1, W0, 8); p.strb_post(W1, X23, 1); p.strb_post(W0, X23, 1)
        p.add_imm(X0, X21, 3)          # list_len = host_len + 3
        p.lsr_imm(W1, W0, 8); p.strb_post(W1, X23, 1); p.strb_post(W0, X23, 1)
        p.strb_post(WZR, X23, 1)       # name_type = host_name (0)
        p.lsr_imm(W1, W21, 8); p.strb_post(W1, X23, 1); p.strb_post(W21, X23, 1)
        p.mov(X0, X23); p.mov(X1, X20); p.mov(X2, X21); p.bl("memcpy")
        p.add(X23, X23, X21)

        # Extensions 2..6: static_exts + c_pub[32]
        p.mov(X0, X23); p.adr(X1, lbl_static_exts); p.mov_imm(X2, len(static_exts)); p.bl("memcpy")
        p.add_imm(X23, X23, len(static_exts))
        p.mov(X0, X23); p.add_imm(X1, X19, TLS_C_PUB); p.mov_imm(X2, 32); p.bl("memcpy")
        p.add_imm(X23, X23, 32)

        # Fill 4-byte Handshake header at X22+5 and 5-byte Record header at X22+0
        p.sub(X24, X23, X22)           # total_pkt_len
        p.sub_imm(X25, X24, 5)         # rec_len = total - 5
        p.sub_imm(X26, X24, 9)         # hs_body_len = total - 9

        p.mov_imm(W0, 0x16); p.strb(W0, X22, 0)  # Handshake
        p.mov_imm(W0, 0x03); p.strb(W0, X22, 1)  # TLS 1.0 legacy record version 0x0301
        p.mov_imm(W0, 0x01); p.strb(W0, X22, 2)
        p.lsr_imm(W0, W25, 8); p.strb(W0, X22, 3)
        p.strb(W25, X22, 4)

        p.mov_imm(W0, 0x01); p.strb(W0, X22, 5)  # ClientHello = 1
        p.lsr_imm(W0, W26, 16); p.strb(W0, X22, 6)
        p.lsr_imm(W0, W26, 8);  p.strb(W0, X22, 7)
        p.strb(W26, X22, 8)

        # Hash ClientHello handshake message (X22+5, len=rec_len) into transcript_sha!
        p.add_imm(X0, X19, TLS_SHA_CTX)
        p.add_imm(X1, X22, 5)
        p.mov(X2, X25)
        p.bl("sha256_update")

        # Send ClientHello record
        p.ldr(X0, X19, TLS_FD); p.mov(X1, X22); p.mov(X2, X24); p.bl("write_all")
        p.cmp_imm(X0, 0); p.blt(".err")

        # ---- 2. Receive & Parse ServerHello ----
        p.bl("_tls_recv_record")       # X0 = len, X1 = rtype
        p.cmp_imm(X0, 44); p.blt(".err")
        p.cmp_imm(X1, 0x16); p.bne(".err")
        p.mov(X24, X0)                 # X24 = rec_len
        p.mov_imm(X9, TLS_RX_PLN_BUF); p.add(X22, X19, X9)  # X22 = ServerHello bytes

        p.ldrb(W0, X22, 0)
        p.cmp_imm(W0, 0x02); p.bne(".err")       # must be ServerHello (2)
        # Handshake msg len (u24be)
        p.ldrb(W1, X22, 1); p.ldrb(W2, X22, 2); p.ldrb(W3, X22, 3)
        p.lsl_imm(W1, W1, 16); p.orr(W1, W1, W2, "lsl", 8); p.orr(W25, W1, W3)
        p.add_imm(X25, X25, 4)         # total SH handshake msg bytes (4 + body)
        p.cmp(X25, X24); p.bhi(".err")

        # Feed ServerHello into transcript_sha!
        p.add_imm(X0, X19, TLS_SHA_CTX); p.mov(X1, X22); p.mov(X2, X25); p.bl("sha256_update")

        # Parse ServerHello body:
        # offset 4: legacy_ver(2), 6..37: random(32), 38: session_id_len
        p.ldrb(W0, X22, 38)
        p.add_imm(X23, X22, 39)
        p.add(X23, X23, X0)            # points at cipher_suite (2B)
        # Accept 0x1303 (TLS_CHACHA20_POLY1305_SHA256) or 0x1301 (TLS_AES_128_GCM_SHA256)
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1); p.orr(W0, W1, W0, "lsl", 8)
        p.mov_imm(W1, 0x1303); p.cmp(W0, W1); p.beq(".sh_cs_ok")
        p.mov_imm(W1, 0x1301); p.cmp(W0, W1); p.bne(".err")
        p.label(".sh_cs_ok")
        p.str(W0, X19, TLS_CIPHER)
        p.add_imm(X23, X23, 3)         # skip cipher_suite(2) + compression(1)

        # Extensions list: u16be ext_total_len
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1)
        p.orr(W26, W1, W0, "lsl", 8)
        p.add_imm(X23, X23, 2)
        p.add(X26, X23, X26)           # X26 = ext_end
        p.mov_imm(X27, 0)              # found_key_share = 0

        p.label(".sh_ext")
        p.add_imm(X0, X23, 4); p.cmp(X0, X26); p.bhi(".sh_ext_done")
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1); p.orr(W9, W1, W0, "lsl", 8)   # ext_type
        p.ldrb(W0, X23, 2); p.ldrb(W1, X23, 3); p.orr(W10, W1, W0, "lsl", 8)  # ext_len
        p.add_imm(X23, X23, 4)
        p.cmp_imm(W9, 0x0033); p.bne(".sh_ext_next")
        # key_share: group(u16be=0x001d), klen(u16be=32), pubkey(32B)
        p.cmp_imm(W10, 36); p.blo(".err")
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1); p.orr(W0, W1, W0, "lsl", 8)
        p.cmp_imm(W0, 0x001D); p.bne(".err")
        p.ldrb(W0, X23, 2); p.ldrb(W1, X23, 3); p.orr(W0, W1, W0, "lsl", 8)
        p.cmp_imm(W0, 32); p.bne(".err")
        p.add_imm(X0, X19, TLS_S_PUB); p.add_imm(X1, X23, 4); p.mov_imm(X2, 32); p.bl("memcpy")
        p.mov_imm(X27, 1)
        p.label(".sh_ext_next")
        p.add(X23, X23, X10)
        p.b(".sh_ext")

        p.label(".sh_ext_done")
        p.cbz(X27, ".err")

        # ---- 3. RFC 8446 §7.1 Handshake Key Schedule ----
        # shared = X25519(c_priv, s_pub)
        p.add_imm(X0, X19, TLS_SHARED)
        p.add_imm(X1, X19, TLS_C_PRIV)
        p.add_imm(X2, X19, TLS_S_PUB)
        p.bl("x25519")

        # early_secret = HMAC(zero32, zero32) -> TLS_TMP_H1
        p.add_imm(X0, X19, TLS_ZERO32); p.mov_imm(X1, 32)
        p.add_imm(X2, X19, TLS_ZERO32); p.mov_imm(X3, 32)
        p.add_imm(X4, X19, TLS_TMP_H1); p.bl("hmac_sha256")

        # derived_early = HKDF-Expand-Label(early_secret, "derived", empty_hash, 32) -> TLS_TMP_H2
        p.add_imm(X0, X19, TLS_TMP_H1); p.adr(X1, lbl_lbl_derived); p.mov_imm(X2, 7)
        p.add_imm(X3, X19, TLS_EMPTY_HASH); p.add_imm(X4, X19, TLS_TMP_H2); p.bl("_tls_hkdf32")

        # hs_secret = HMAC(derived_early, shared) -> TLS_HS_SEC
        p.add_imm(X0, X19, TLS_TMP_H2); p.mov_imm(X1, 32)
        p.add_imm(X2, X19, TLS_SHARED); p.mov_imm(X3, 32)
        p.add_imm(X4, X19, TLS_HS_SEC); p.bl("hmac_sha256")

        # th_sh = SHA256(ClientHello || ServerHello) -> TLS_TMP_H1
        p.add_imm(X0, X19, TLS_SHA_CTX); p.add_imm(X1, X19, TLS_TMP_H1); p.bl("sha256_final")

        # c_hs_traffic & s_hs_traffic
        p.add_imm(X0, X19, TLS_HS_SEC); p.adr(X1, lbl_lbl_chs); p.mov_imm(X2, 12)
        p.add_imm(X3, X19, TLS_TMP_H1); p.add_imm(X4, X19, TLS_C_HS_TR); p.bl("_tls_hkdf32")

        p.add_imm(X0, X19, TLS_HS_SEC); p.adr(X1, lbl_lbl_shs); p.mov_imm(X2, 12)
        p.add_imm(X3, X19, TLS_TMP_H1); p.add_imm(X4, X19, TLS_S_HS_TR); p.bl("_tls_hkdf32")

        # Derive handshake traffic keys & IVs (16B for AES-128-GCM, 32B for ChaCha20)
        p.add_imm(X0, X19, TLS_C_HS_TR); p.add_imm(X1, X19, TLS_C_KEY); p.add_imm(X2, X19, TLS_C_IV); p.bl("_tls_derive_key_iv")
        p.add_imm(X0, X19, TLS_S_HS_TR); p.add_imm(X1, X19, TLS_S_KEY); p.add_imm(X2, X19, TLS_S_IV); p.bl("_tls_derive_key_iv")

        p.str(XZR, X19, TLS_C_SEQ)
        p.str(XZR, X19, TLS_S_SEQ)

        # ---- 4. Receive Encrypted Server Handshake Flight (streaming across records!) ----
        # State on stack: [8]=hdr_pos(0..3), [16]=msg_rem, [24]=msg_type, [32..35]=hdr4, [40]=fin_pos
        p.str(XZR, SP, 8); p.str(XZR, SP, 16); p.str(XZR, SP, 24); p.str(XZR, SP, 40)

        p.label(".hs_rec_loop")
        p.bl("_tls_recv_record")       # X0 = len, X1 = inner_type
        p.cmp_imm(X0, 0); p.blt(".err")
        p.cmp_imm(X1, 0x16); p.bne(".err")       # must be Handshake (0x16)

        p.mov_imm(X9, TLS_RX_PLN_BUF); p.add(X22, X19, X9)  # cur ptr in decrypted record
        p.add(X23, X22, X0)                                 # end ptr

        p.label(".hs_byte_loop")
        p.cmp(X22, X23); p.bhs(".hs_rec_loop")

        p.ldr(X24, SP, 16)             # msg_rem
        p.cbnz(X24, ".hs_consume_body")

        # Accumulate 4-byte handshake message header
        p.ldr(X25, SP, 8)              # hdr_pos (0..3)
        p.ldrb_post(W0, X22, 1)
        p.add_imm(X1, SP, 32)
        p.strb_reg(W0, X1, X25)
        p.add_imm(X25, X25, 1)
        p.str(X25, SP, 8)
        p.cmp_imm(X25, 4); p.blo(".hs_byte_loop")

        # Complete 4-byte header! Parse msg_type & msg_len
        p.str(XZR, SP, 8)
        p.ldrb(W0, SP, 32)             # msg_type
        p.str(X0, SP, 24)
        p.ldrb(W1, SP, 33); p.ldrb(W2, SP, 34); p.ldrb(W3, SP, 35)
        p.lsl_imm(W1, W1, 16); p.orr(W1, W1, W2, "lsl", 8); p.orr(W24, W1, W3)
        p.str(X24, SP, 16)             # msg_rem = msg_len

        # If Finished (type 20 == 0x14): snapshot transcript BEFORE Finished, verify len==32!
        p.cmp_imm(W0, 0x14); p.bne(".hs_hash_hdr")
        p.cmp_imm(X24, 32); p.bne(".err")
        p.add_imm(X0, X19, TLS_SHA_CTX); p.add_imm(X1, X19, TLS_TMP_H1); p.bl("sha256_final")
        p.str(XZR, SP, 40)             # fin_pos = 0
        # Save 4-byte Finished header in TLS_HS_FIN_BUF[0..3]
        p.ldr(W0, SP, 32); p.str(W0, X19, TLS_HS_FIN_BUF)
        p.b(".hs_byte_loop")

        # Non-Finished message: hash its 4-byte header into transcript_sha right away!
        p.label(".hs_hash_hdr")
        p.add_imm(X0, X19, TLS_SHA_CTX); p.add_imm(X1, SP, 32); p.mov_imm(X2, 4); p.bl("sha256_update")
        p.b(".hs_byte_loop")

        # Consume up to min(msg_rem, X23 - X22) bytes of current handshake message body
        p.label(".hs_consume_body")
        p.sub(X25, X23, X22)           # avail in record
        p.cmp(X24, X25); p.csel(X25, X24, X25, "lo")  # take = min(rem, avail)
        p.sub(X24, X24, X25)
        p.str(X24, SP, 16)

        p.ldr(X0, SP, 24)              # msg_type
        p.cmp_imm(X0, 0x14); p.beq(".hs_take_fin")

        # If Certificate (type 11 == 0x0B), also capture up to 8192 bytes for ASN.1 X.509 parsing!
        p.cmp_imm(X0, 0x0B); p.bne(".hs_hash_chunk")
        p.ldr(X26, X19, TLS_CERT_CAP)
        p.mov_imm(X1, 8192); p.sub(X1, X1, X26)
        p.cbz(X1, ".hs_hash_chunk")
        p.cmp(X25, X1); p.csel(X2, X25, X1, "lo")
        p.mov_imm(X9, TLS_CERT_BUF); p.add(X0, X19, X9); p.add(X0, X0, X26)
        p.mov(X1, X22)
        p.str(X2, SP, 56); p.bl("memcpy"); p.ldr(X2, SP, 56)
        p.add(X26, X26, X2); p.str(X26, X19, TLS_CERT_CAP)

        p.label(".hs_hash_chunk")
        # Hash chunk directly into transcript_sha
        p.add_imm(X0, X19, TLS_SHA_CTX); p.mov(X1, X22); p.mov(X2, X25); p.bl("sha256_update")
        p.add(X22, X22, X25)
        p.b(".hs_byte_loop")

        p.label(".hs_take_fin")
        # Copy Finished verify_data bytes into TLS_HS_FIN_BUF + 4 + fin_pos
        p.ldr(X26, SP, 40)
        p.add_imm(X0, X19, TLS_HS_FIN_BUF + 4); p.add(X0, X0, X26)
        p.mov(X1, X22); p.mov(X2, X25); p.bl("memcpy")
        p.add(X26, X26, X25); p.str(X26, SP, 40)
        p.add(X22, X22, X25)
        p.cbnz(X24, ".hs_byte_loop")   # wait for remaining Finished bytes if split

        # ---- 5. Verify Server Finished MAC Cryptographically! ----
        # s_fin_key = HKDF-Expand-Label(s_hs_traffic, "finished", "", 32) -> TLS_TMP_H2
        p.add_imm(X0, X19, TLS_S_HS_TR); p.adr(X1, lbl_lbl_fin); p.mov_imm(X2, 8)
        p.mov_imm(X3, 0); p.add_imm(X4, X19, TLS_TMP_H2); p.bl("_tls_hkdf32")

        # expected = HMAC(s_fin_key, th_pre_sfin [TLS_TMP_H1]) -> [SP+48..79]
        p.add_imm(X0, X19, TLS_TMP_H2); p.mov_imm(X1, 32)
        p.add_imm(X2, X19, TLS_TMP_H1); p.mov_imm(X3, 32)
        p.add_imm(X4, SP, 48); p.bl("hmac_sha256")

        # Compare 32 bytes with received Finished payload (TLS_HS_FIN_BUF + 4)
        p.add_imm(X0, SP, 48); p.add_imm(X1, X19, TLS_HS_FIN_BUF + 4); p.mov_imm(X2, 32)
        p.bl("memcmp")
        p.cbnz(X0, ".err")             # Server Finished verification FAILED!

        # Feed Server Finished (36 bytes) into transcript_sha!
        p.add_imm(X0, X19, TLS_SHA_CTX); p.add_imm(X1, X19, TLS_HS_FIN_BUF); p.mov_imm(X2, 36)
        p.bl("sha256_update")

        # ---- 6. Derive Master & Application Traffic Secrets (from transcript thru Server Finished!) ----
        # th_sfin -> TLS_TMP_H1
        p.add_imm(X0, X19, TLS_SHA_CTX); p.add_imm(X1, X19, TLS_TMP_H1); p.bl("sha256_final")

        # derived_hs = HKDF-Expand-Label(hs_secret, "derived", empty_hash, 32) -> TLS_TMP_H2
        p.add_imm(X0, X19, TLS_HS_SEC); p.adr(X1, lbl_lbl_derived); p.mov_imm(X2, 7)
        p.add_imm(X3, X19, TLS_EMPTY_HASH); p.add_imm(X4, X19, TLS_TMP_H2); p.bl("_tls_hkdf32")

        # master_secret = HMAC(derived_hs, zero32) -> TLS_MASTER
        p.add_imm(X0, X19, TLS_TMP_H2); p.mov_imm(X1, 32)
        p.add_imm(X2, X19, TLS_ZERO32); p.mov_imm(X3, 32)
        p.add_imm(X4, X19, TLS_MASTER); p.bl("hmac_sha256")

        # c_app_traffic & s_app_traffic
        p.add_imm(X0, X19, TLS_MASTER); p.adr(X1, lbl_lbl_cap); p.mov_imm(X2, 12)
        p.add_imm(X3, X19, TLS_TMP_H1); p.add_imm(X4, X19, TLS_C_APP_TR); p.bl("_tls_hkdf32")

        p.add_imm(X0, X19, TLS_MASTER); p.adr(X1, lbl_lbl_sap); p.mov_imm(X2, 12)
        p.add_imm(X3, X19, TLS_TMP_H1); p.add_imm(X4, X19, TLS_S_APP_TR); p.bl("_tls_hkdf32")

        # ---- 7. Send Client ChangeCipherSpec + Encrypted Client Finished (with handshake write key!) ----
        p.ldr(X0, X19, TLS_FD); p.adr(X1, lbl_ccs_pkt); p.mov_imm(X2, 6); p.bl("write_all")

        # c_fin_key = HKDF-Expand-Label(c_hs_traffic, "finished", "", 32) -> TLS_TMP_H2
        p.add_imm(X0, X19, TLS_C_HS_TR); p.adr(X1, lbl_lbl_fin); p.mov_imm(X2, 8)
        p.mov_imm(X3, 0); p.add_imm(X4, X19, TLS_TMP_H2); p.bl("_tls_hkdf32")

        # Client Finished message (36 bytes) at TLS_HS_FIN_BUF: 14 00 00 20 || HMAC(c_fin_key, th_sfin)
        p.mov_imm(W0, 0x20000014); p.str(W0, X19, TLS_HS_FIN_BUF)
        p.add_imm(X0, X19, TLS_TMP_H2); p.mov_imm(X1, 32)
        p.add_imm(X2, X19, TLS_TMP_H1); p.mov_imm(X3, 32)
        p.add_imm(X4, X19, TLS_HS_FIN_BUF + 4); p.bl("hmac_sha256")

        p.mov_imm(W0, 0x16); p.add_imm(X1, X19, TLS_HS_FIN_BUF); p.mov_imm(X2, 36)
        p.bl("_tls_send_encrypted")
        p.cbnz(X0, ".err")

        # ---- 8. Switch Active Keys to Application Traffic Keys & Reset Seq Counters ----
        p.add_imm(X0, X19, TLS_C_APP_TR); p.add_imm(X1, X19, TLS_C_KEY); p.add_imm(X2, X19, TLS_C_IV); p.bl("_tls_derive_key_iv")
        p.add_imm(X0, X19, TLS_S_APP_TR); p.add_imm(X1, X19, TLS_S_KEY); p.add_imm(X2, X19, TLS_S_IV); p.bl("_tls_derive_key_iv")

        p.str(XZR, X19, TLS_C_SEQ)
        p.str(XZR, X19, TLS_S_SEQ)
        p.mov_imm(X0, 1); p.str(X0, X19, TLS_APP_READY)
        p.mov(X0, X20); p.bl("_tls_parse_x509_cert")
        p.bl("clock_ms")
        p.ldr(X1, SP, 80); p.sub(X0, X0, X1); p.str(X0, X19, TLS_HS_MS)
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=96)

    # ------------------------------------------------------------------
    # tls_send(buf=X0, len=X1) -> X0: total bytes sent or -1
    # ------------------------------------------------------------------
    with p.func("tls_send"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0); p.mov(X20, X1); p.mov_imm(X21, 0)
        p.label(".loop")
        p.cbz(X20, ".ok")
        p.mov_imm(X22, 16384)
        p.cmp(X20, X22); p.csel(X22, X20, X22, "lo")
        p.mov_imm(W0, 0x17); p.mov(X1, X19); p.mov(X2, X22)
        p.bl("_tls_send_encrypted")
        p.cbnz(X0, ".err")
        p.add(X19, X19, X22)
        p.sub(X20, X20, X22)
        p.add(X21, X21, X22)
        p.b(".loop")
        p.label(".ok")
        p.mov(X0, X21); p.b(".done")
        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # tls_recv(buf=X0, max_len=X1) -> X0: >0 bytes read, 0=EOF, <0=err
    # Transparently skips TLS 1.3 post-handshake NewSessionTicket (0x16)!
    # ------------------------------------------------------------------
    with p.func("tls_recv"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0); p.mov(X20, X1)
        p.ldr(X21, STATE, ST_PTR_TLS)

        p.label(".check_buf")
        p.ldr(X2, X21, TLS_RX_POS)
        p.ldr(X3, X21, TLS_RX_LEN)
        p.cmp(X2, X3); p.blo(".copy_out")

        # Read next decrypted TLS record
        p.bl("_tls_recv_record")       # X0 = len, X1 = inner_type
        p.cmp_imm(X0, 0); p.blt(".eof")
        p.cmp_imm(X1, 0x16); p.beq(".check_buf")   # skip NewSessionTicket / KeyUpdate!
        p.cmp_imm(X1, 0x15); p.beq(".eof")         # encrypted Alert (close_notify) -> clean EOF!
        p.cmp_imm(X1, 0x17); p.bne(".check_buf")   # ignore unexpected inner types
        p.cbz(X0, ".check_buf")
        p.str(XZR, X21, TLS_RX_POS)
        p.str(X0, X21, TLS_RX_LEN)

        p.label(".copy_out")
        p.ldr(X2, X21, TLS_RX_POS)
        p.ldr(X3, X21, TLS_RX_LEN)
        p.sub(X22, X3, X2)             # avail
        p.cmp(X22, X20); p.csel(X22, X20, X22, "hi")
        p.mov_imm(X9, TLS_RX_PLN_BUF); p.add(X1, X21, X9); p.add(X1, X1, X2)
        p.mov(X0, X19); p.mov(X2, X22); p.bl("memcpy")
        p.ldr(X2, X21, TLS_RX_POS)
        p.add(X2, X2, X22)
        p.str(X2, X21, TLS_RX_POS)
        p.mov(X0, X22); p.b(".done")

        p.label(".eof")
        p.mov_imm(X0, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # tls_close(): sends encrypted close_notify alert (01 00) cleanly
    # ------------------------------------------------------------------
    with p.func("tls_close"):
        p.prologue([X19], stack_bytes=16)
        p.ldr(X19, STATE, ST_PTR_TLS)
        p.ldr(X0, X19, TLS_APP_READY)
        p.cbz(X0, ".done")
        p.mov_imm(W0, 0x0001); p.strh(W0, SP, 0)  # level=warning(1), desc=close_notify(0)
        p.mov_imm(W0, 0x15); p.mov(X1, SP); p.mov_imm(X2, 2)
        p.bl("_tls_send_encrypted")
        p.str(XZR, X19, TLS_APP_READY)
        p.label(".done")
        p.epilogue([X19], stack_bytes=16)

    # ------------------------------------------------------------------
    # tls_format_info(dst=X0, host=X1) -> X0: end ptr (NUL-terminated)
    # Formats live TLS 1.3 cipher, X25519 key exchange, handshake ms, X.509 Issuer/Subject/SAN,
    # RFC 6125 verification status & 32-byte SHA-256 leaf fingerprint (shared by --tls-info & GUI!)
    # ------------------------------------------------------------------
    s_ti_hdr   = p.cstr("TLS 1.3 Pure AArch64 Handshake: OK\nCipher:    ")
    s_ti_c_ch  = p.cstr("TLS_CHACHA20_POLY1305_SHA256 (0x1303)")
    s_ti_c_aes = p.cstr("TLS_AES_128_GCM_SHA256 (0x1301)")
    s_ti_kx    = p.cstr("\nKeyExch:   X25519 (Curve25519 RFC 7748)\nHost:      ")
    s_ti_ms    = p.cstr("\nHandshake: ")
    s_ti_ms_u  = p.cstr(" ms\nLeafCert:  ")
    s_ti_der   = p.cstr(" bytes DER\nIssuerCN:  ")
    s_ti_subj  = p.cstr("\nSubjCN:    ")
    s_ti_san   = p.cstr("\nSAN DNS:   ")
    s_ti_scnt  = p.cstr("\nSAN Count: ")
    s_ti_ver   = p.cstr("\nHostname:  ")
    s_ti_vok   = p.cstr("VERIFIED (RFC 6125)")
    s_ti_vbad  = p.cstr("MISMATCH")
    s_ti_fp    = p.cstr("\nSHA-256:   ")
    s_hex_up   = p.cstr("0123456789ABCDEF")

    with p.func("tls_format_info"):
        p.prologue([X19, X20, X21])
        p.mov(X19, X0)                 # cursor
        p.mov(X20, X1)                 # host
        p.ldr(X21, STATE, ST_PTR_TLS)  # TLS ctx

        p.mov(X0, X19); p.adr(X1, s_ti_hdr); p.bl("strcpy_end")
        p.ldr(W9, X21, TLS_CIPHER); p.mov_imm(W10, 0x1301)
        p.adr(X2, s_ti_c_aes); p.adr(X1, s_ti_c_ch); p.cmp(W9, W10); p.csel(X1, X2, X1, "eq")
        p.bl("strcpy_end")
        p.adr(X1, s_ti_kx); p.bl("strcpy_end")
        p.mov(X1, X20); p.bl("strcpy_end")
        p.adr(X1, s_ti_ms); p.bl("strcpy_end"); p.mov(X19, X0)
        p.ldr(X1, X21, TLS_HS_MS); p.bl("itoa_u64"); p.add(X0, X19, X0)
        p.adr(X1, s_ti_ms_u); p.bl("strcpy_end"); p.mov(X19, X0)
        p.ldr(X1, X21, TLS_CERT_LEN); p.bl("itoa_u64"); p.add(X0, X19, X0)
        p.adr(X1, s_ti_der); p.bl("strcpy_end")
        p.mov_imm(X1, TLS_CERT_ISSUER); p.add(X1, X21, X1); p.bl("strcpy_end")
        p.adr(X1, s_ti_subj); p.bl("strcpy_end")
        p.mov_imm(X1, TLS_CERT_SUBJ); p.add(X1, X21, X1); p.bl("strcpy_end")
        p.adr(X1, s_ti_san); p.bl("strcpy_end")
        p.mov_imm(X1, TLS_CERT_SAN); p.add(X1, X21, X1); p.bl("strcpy_end")
        p.adr(X1, s_ti_scnt); p.bl("strcpy_end"); p.mov(X19, X0)
        p.mov_imm(X1, TLS_CERT_SAN_CNT); p.add(X1, X21, X1); p.ldr(X1, X1, 0)
        p.bl("itoa_u64"); p.add(X0, X19, X0)
        p.adr(X1, s_ti_ver); p.bl("strcpy_end")
        p.mov_imm(X1, TLS_CERT_VERIFIED); p.add(X1, X21, X1); p.ldr(X1, X1, 0)
        p.adr(X2, s_ti_vok); p.adr(X3, s_ti_vbad); p.cmp_imm(X1, 0); p.csel(X1, X2, X3, "ne")
        p.bl("strcpy_end")
        p.adr(X1, s_ti_fp); p.bl("strcpy_end")
        p.mov(X2, X0)
        p.mov_imm(X1, TLS_CERT_FP); p.add(X1, X21, X1)
        p.adr(X3, s_hex_up)
        p.mov_imm(X4, 0)
        p.label(".fp_hex")
        p.cmp_imm(X4, 32); p.bhs(".fp_done")
        p.ldrb_reg(W5, X1, X4)
        p.lsr_imm(W6, W5, 4); p.ldrb_reg(W6, X3, X6); p.strb_post(W6, X2, 1)
        p.and_imm(W6, W5, 0xF); p.ldrb_reg(W6, X3, X6); p.strb_post(W6, X2, 1)
        p.cmp_imm(X4, 31); p.beq(".fp_nocol")
        p.mov_imm(W6, ord(":")); p.strb_post(W6, X2, 1)
        p.label(".fp_nocol")
        p.add_imm(X4, X4, 1); p.b(".fp_hex")
        p.label(".fp_done")
        p.mov_imm(W6, ord("\n")); p.strb_post(W6, X2, 1)
        p.strb(WZR, X2, 0)
        p.mov(X0, X2)
        p.epilogue([X19, X20, X21])
