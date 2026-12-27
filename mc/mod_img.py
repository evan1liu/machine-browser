"""Stage 5C: Pure AArch64 Machine-Code Inline Image Decoder (PNG + RFC 1951 Inflate + BMP + Base64!).

ZERO libpng, ZERO zlib, ZERO libjpeg, ZERO libc!
Implements completely in hand-encoded 32-bit ARMv8-A machine code:
  1. Base64 decoder (for `data:image/png;base64,...` and `data:image/bmp;base64,...`)
  2. RFC 1951 DEFLATE Inflate (BTYPE=0 stored, BTYPE=1 fixed Huffman, BTYPE=2 dynamic Huffman)
  3. Full PNG decoder (IHDR, PLTE, multi-IDAT, all 5 scanline filters None/Sub/Up/Avg/Paeth,
     ColorTypes 0=Gray, 2=RGB, 3=Palette, 4=GrayA, 6=RGBA with alpha blending onto ST_PAGE_BG!)
  4. 24-bit & 32-bit uncompressed BMP decoder (bottom-up and top-down)
"""

from __future__ import annotations
import math
import struct
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X16, X17, X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15, W16,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .syscalls import SYS_openat, SYS_read, SYS_close, AT_FDCWD, O_RDONLY
from .state import (
    ST_PTR_IMG_POOL, ST_IMG_POOL_POS, ST_IMG_FETCH_CNT, ST_PAGE_BG, ST_PTR_PATH,
    ST_URL_SCHEME, ST_URL_PORT, ST_PTR_URL, ST_PTR_HOST,
    ST_NET_FD, ST_NET_IS_TLS, ST_PTR_SCRATCH, ST_PTR_TLS,
)
from .mod_tls import TLS_CERT_ISSUER

# Partition of BUF_IMG_POOL (5 MB = 0x500000):
#   0x000000 .. 0x2FFFFF (3 MB): persistent decoded 32bpp XRGB images for current page
#   0x300000 .. 0x37FFFF (512 KB): temp raw downloaded/decoded image file bytes
#   0x380000 .. 0x3FFFFF (512 KB): temp concatenated PNG IDAT stream
#   0x400000 .. 0x4EFFFF (960 KB): temp inflated PNG raw scanlines
#   0x4F0000 .. 0x4FFFFF (64 KB):  temp Huffman tables + PLTE palette + inflate state
CAP_IMG_PIXELS = 0x300000
IMG_TMP_FILE   = 0x300000
IMG_TMP_IDAT   = 0x380000
IMG_TMP_RAW    = 0x400000
IMG_TMP_WORK   = 0x4F0000

# Offsets inside IMG_TMP_WORK (64 KB):
#   0x0000: Inflate bit-reader state (32 B): [0]=src_cur, [8]=src_end, [16]=bit_buf, [24]=bit_cnt
#   0x0020: litlen Huffman table (640 B): counts[16]*2 (32B) + symbols[288]*2 (576B)
#   0x02A0: dist Huffman table (128 B):   counts[16]*2 (32B) + symbols[32]*2 (64B)
#   0x0320: codelen Huffman table (128 B)
#   0x03A0: temp lengths[336] (u8 array)
#   0x0500: PLTE palette[768] (256 * 3 RGB)
INF_SRC_CUR  = 0x0000
INF_SRC_END  = 0x0008
INF_BIT_BUF  = 0x0010
INF_BIT_CNT  = 0x0018
INF_LIT_TBL  = 0x0020
INF_DST_TBL  = 0x02A0
INF_CL_TBL   = 0x0320
INF_LENS_BUF = 0x03A0
PNG_PLTE_BUF = 0x0500

# RFC 1951 Length/Distance tables
LEN_BASE = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
]
LEN_EXTRA = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
]
DIST_BASE = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
]
DIST_EXTRA = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
]
CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

# ITU-T T.81 Baseline JPEG constants & IMG_TMP_WORK layout (6 KB at IMG_TMP_WORK)
JPG_ZIGZAG = [
     0,  1,  8, 16,  9,  2,  3, 10, 17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
]
JPG_IDCT_T = [
    round(2048.0 * ((1.0 / math.sqrt(2.0) if u == 0 else 1.0) / 2.0) * math.cos((2 * x + 1) * u * math.pi / 16.0))
    for u in range(8) for x in range(8)
]
J_CUR, J_END, J_BB, J_BC       = 0x000, 0x008, 0x010, 0x018
J_W, J_H, J_NCOMP, J_MAXH      = 0x020, 0x028, 0x030, 0x038
J_MAXV, J_DRI, J_DST, J_RST    = 0x040, 0x048, 0x050, 0x058
J_MCUW, J_MCUH                 = 0x060, 0x068
J_COMP                         = 0x080  # 3 * 32 B: id(0),hs(4),vs(8),qt(12),dc_t(16),ac_t(20),dc_pred(24)
J_QTAB                         = 0x100  # 4 * 64 B (u8 zigzag order)
J_BLK                          = 0x200  # 64 * 4 B (s32 dequantized coeffs)
J_TMP                          = 0x300  # 64 * 4 B (s32 row-IDCT scratch)
J_MPIX                         = 0x400  # 3 * 256 B (u8 decoded MCU blocks)
J_HTAB                         = 0x800  # 8 * 512 B (counts[16]*u16 + vals[256]*u8)


def emit_img(p: Program) -> None:
    """Emit base64, RFC 1951 Inflate, PNG decoder, BMP decoder, and image loader."""

    lbl_len_base   = p.rodata(struct.pack(f"<{len(LEN_BASE)}H", *LEN_BASE), align=2, name="inf_len_base")
    lbl_len_extra  = p.rodata(bytes(LEN_EXTRA), align=1, name="inf_len_extra")
    lbl_dist_base  = p.rodata(struct.pack(f"<{len(DIST_BASE)}H", *DIST_BASE), align=2, name="inf_dist_base")
    lbl_dist_extra = p.rodata(bytes(DIST_EXTRA), align=1, name="inf_dist_extra")
    lbl_cl_order   = p.rodata(bytes(CL_ORDER), align=1, name="inf_cl_order")
    lbl_png_sig    = p.rodata(b"\x89PNG\r\n\x1a\n", align=8, name="png_signature")
    lbl_jpg_zz     = p.rodata(bytes(JPG_ZIGZAG), align=8, name="jpg_zigzag")
    lbl_jpg_idct   = p.rodata(struct.pack("<64h", *JPG_IDCT_T), align=8, name="jpg_idct_cos")
    s_data_pfx     = p.cstr("data:")
    s_b64_marker   = p.cstr(";base64,")
    s_file_pfx     = p.cstr("file://")
    s_http_pfx     = p.cstr("http://")
    s_https_pfx    = p.cstr("https://")
    s_png_ext      = p.cstr(".png")
    s_bmp_ext      = p.cstr(".bmp")
    s_jpg_ext      = p.cstr(".jpg")
    s_jpeg_ext     = p.cstr(".jpeg")
    s_http_get     = p.cstr("GET ")
    s_http_h11     = p.cstr(" HTTP/1.1\r\nHost: ")
    s_http_imgtail = p.cstr("\r\nUser-Agent: MachineBrowser/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
    s_te_chunk     = p.cstr("chunked")

    # ==================================================================
    # base64_decode(src=X0, src_len=X1, dst=X2, dst_cap=X3) -> X0: decoded len
    # ==================================================================
    with p.func("base64_decode"):
        p.mov(X4, X0)                  # cur
        p.add(X5, X0, X1)              # end
        p.mov(X6, X2)                  # dst start
        p.mov(X7, X2)                  # dst cur
        p.add(X8, X2, X3)              # dst end
        p.mov_imm(W9, 0)               # bit acc
        p.mov_imm(W10, 0)              # bit count

        p.label(".loop")
        p.cmp(X4, X5); p.bhs(".done")
        p.ldrb_post(W11, X4, 1)
        p.cmp_imm(W11, ord("=")); p.beq(".done")
        # Map A-Z -> 0..25, a-z -> 26..51, 0-9 -> 52..61, '+' -> 62, '/' -> 63
        p.sub_imm(W12, W11, ord("A")); p.cmp_imm(W12, 25); p.bls(".got")
        p.sub_imm(W12, W11, ord("a")); p.cmp_imm(W12, 25); p.bhi(".try_d")
        p.add_imm(W12, W12, 26); p.b(".got")
        p.label(".try_d")
        p.sub_imm(W12, W11, ord("0")); p.cmp_imm(W12, 9); p.bhi(".try_sym")
        p.add_imm(W12, W12, 52); p.b(".got")
        p.label(".try_sym")
        p.cmp_imm(W11, ord("+")); p.bne(".try_sl")
        p.mov_imm(W12, 62); p.b(".got")
        p.label(".try_sl")
        p.cmp_imm(W11, ord("/")); p.bne(".loop")
        p.mov_imm(W12, 63)

        p.label(".got")
        p.lsl_imm(W9, W9, 6)
        p.orr(W9, W9, W12)
        p.add_imm(W10, W10, 6)
        p.cmp_imm(W10, 8); p.blo(".loop")
        p.sub_imm(W10, W10, 8)
        p.cmp(X7, X8); p.bhs(".done")
        p.lsr(W13, W9, W10)
        p.strb_post(W13, X7, 1)
        p.b(".loop")

        p.label(".done")
        p.sub(X0, X7, X6)
        p.ret()

    # ==================================================================
    # RFC 1951 DEFLATE Inflate helpers (work ptr in X27 = IMG_POOL + IMG_TMP_WORK)
    # ==================================================================

    # _inf_read_bits(work=X0, nbits=X1) -> X0: bits (LSB-first)
    with p.func("_inf_read_bits"):
        p.ldr(X2, X0, INF_BIT_BUF)
        p.ldr(X3, X0, INF_BIT_CNT)
        p.ldr(X4, X0, INF_SRC_CUR)
        p.ldr(X5, X0, INF_SRC_END)
        p.label(".fill")
        p.cmp(X3, X1); p.bhs(".have")
        p.cmp(X4, X5); p.bhs(".have")
        p.ldrb_post(W6, X4, 1)
        p.lsl(X6, X6, X3)
        p.orr(X2, X2, X6)
        p.add_imm(X3, X3, 8)
        p.b(".fill")
        p.label(".have")
        p.mov_imm(X6, 1)
        p.lsl(X6, X6, X1)
        p.sub_imm(X6, X6, 1)           # mask = (1 << n) - 1
        p.and_(X7, X2, X6)             # result
        p.lsr(X2, X2, X1)
        p.subs(X3, X3, X1)
        p.csel(X3, XZR, X3, "lt")
        p.str(X2, X0, INF_BIT_BUF)
        p.str(X3, X0, INF_BIT_CNT)
        p.str(X4, X0, INF_SRC_CUR)
        p.mov(X0, X7)
        p.ret()

    # _huff_build(tbl=X0, lengths=X1, num_syms=X2)
    # tbl: counts[16]*u16 at +0 (32B), symbols[N]*u16 at +32
    with p.func("_huff_build"):
        p.prologue([X19], stack_bytes=48)  # [SP+0..31] = offsets[16]*u16
        # Zero counts[16]
        p.stp(XZR, XZR, X0, 0); p.stp(XZR, XZR, X0, 16)
        # Count lengths
        p.mov_imm(X3, 0)
        p.label(".cloop")
        p.cmp(X3, X2); p.bhs(".prefix")
        p.ldrb_reg(W4, X1, X3)         # len (0..15)
        p.cbz(W4, ".cnext")
        p.ldrh_reg(W5, X0, X4, scaled=True)
        p.add_imm(W5, W5, 1)
        p.strh_reg(W5, X0, X4, scaled=True)
        p.label(".cnext")
        p.add_imm(X3, X3, 1); p.b(".cloop")

        # Prefix sums into offsets[1..15] at SP
        p.label(".prefix")
        p.strh(WZR, SP, 0)
        p.mov_imm(X3, 1)               # len = 1..15
        p.mov_imm(W4, 0)               # sum
        p.label(".ploop")
        p.strh_reg(W4, SP, X3, scaled=True)
        p.ldrh_reg(W5, X0, X3, scaled=True)
        p.add(W4, W4, W5)
        p.add_imm(X3, X3, 1)
        p.cmp_imm(X3, 16); p.blo(".ploop")

        # Fill symbols[offsets[len]++] = sym
        p.add_imm(X6, X0, 32)          # symbols[] base
        p.mov_imm(X3, 0)
        p.label(".sloop")
        p.cmp(X3, X2); p.bhs(".done")
        p.ldrb_reg(W4, X1, X3)         # len
        p.cbz(W4, ".snext")
        p.ldrh_reg(W5, SP, X4, scaled=True)   # off = offsets[len]
        p.strh_reg(W3, X6, X5, scaled=True)   # symbols[off] = sym
        p.add_imm(W5, W5, 1)
        p.strh_reg(W5, SP, X4, scaled=True)
        p.label(".snext")
        p.add_imm(X3, X3, 1); p.b(".sloop")

        p.label(".done")
        p.epilogue([X19], stack_bytes=48)

    # _huff_decode(work=X0, tbl=X1) -> X0: decoded symbol or -1
    with p.func("_huff_decode"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0)                 # work
        p.mov(X20, X1)                 # tbl
        p.mov_imm(X21, 0)              # code = 0
        p.mov_imm(X22, 0)              # first = 0
        p.mov_imm(X23, 0)              # index = 0
        p.mov_imm(X24, 1)              # len = 1..15

        p.label(".loop")
        p.mov(X0, X19); p.mov_imm(X1, 1); p.bl("_inf_read_bits")
        p.orr(X21, X0, X21, "lsl", 1)  # code = (code << 1) | bit
        p.ldrh_reg(W2, X20, X24, scaled=True)  # count = counts[len]
        p.add(X3, X22, X2)             # first + count
        p.cmp(X21, X3); p.bge(".next")
        # Found: symbols[index + (code - first)]
        p.sub(X4, X21, X22)
        p.add(X4, X4, X23)
        p.add_imm(X5, X20, 32)
        p.ldrh_reg(W0, X5, X4, scaled=True)
        p.b(".done")

        p.label(".next")
        p.add(X23, X23, X2)            # index += count
        p.add(X22, X22, X2)
        p.lsl_imm(X22, X22, 1)         # first = (first + count) << 1
        p.add_imm(X24, X24, 1)
        p.cmp_imm(X24, 16); p.blo(".loop")
        p.mov_imm(X0, -1)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # deflate_inflate(src=X0, src_len=X1, dst=X2, dst_cap=X3) -> X0: inflated len or -1
    with p.func("deflate_inflate"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)
        p.mov(X19, X2)                 # dst_start
        p.mov(X20, X2)                 # dst_cur
        p.add(X21, X2, X3)             # dst_end

        p.ldr(X27, STATE, ST_PTR_IMG_POOL)
        p.mov_imm(X9, IMG_TMP_WORK)
        p.add(X27, X27, X9)            # X27 = work base

        p.str(X0, X27, INF_SRC_CUR)
        p.add(X9, X0, X1); p.str(X9, X27, INF_SRC_END)
        p.str(XZR, X27, INF_BIT_BUF)
        p.str(XZR, X27, INF_BIT_CNT)

        p.label(".blk_loop")
        p.mov(X0, X27); p.mov_imm(X1, 1); p.bl("_inf_read_bits")
        p.mov(X22, X0)                 # X22 = bfinal
        p.mov(X0, X27); p.mov_imm(X1, 2); p.bl("_inf_read_bits")
        p.cmp_imm(X0, 0); p.beq(".btype0")
        p.cmp_imm(X0, 1); p.beq(".btype1")
        p.cmp_imm(X0, 2); p.beq(".btype2")
        p.b(".err")

        # --- BTYPE 0: Stored uncompressed block ---
        p.label(".btype0")
        # Byte-align: discard remaining bits in current byte (keep whole bytes in bit_buf? simpler: rewind src_cur by bit_cnt>>3!)
        p.ldr(X3, X27, INF_BIT_CNT)
        p.lsr_imm(X4, X3, 3)
        p.ldr(X5, X27, INF_SRC_CUR)
        p.sub(X5, X5, X4)
        p.str(XZR, X27, INF_BIT_BUF)
        p.str(XZR, X27, INF_BIT_CNT)
        p.ldr(X6, X27, INF_SRC_END)
        p.add_imm(X7, X5, 4); p.cmp(X7, X6); p.bhi(".err")
        p.ldrb(W8, X5, 0); p.ldrb(W9, X5, 1)
        p.orr(W8, W8, W9, "lsl", 8)    # X8 = len
        p.add_imm(X5, X5, 4)
        p.add(X7, X5, X8); p.cmp(X7, X6); p.bhi(".err")
        p.add(X9, X20, X8); p.cmp(X9, X21); p.bhi(".err")
        p.str(X7, X27, INF_SRC_CUR)
        p.str(X8, SP, 0)
        p.mov(X0, X20); p.mov(X1, X5); p.mov(X2, X8); p.bl("memcpy")
        p.ldr(X8, SP, 0)
        p.add(X20, X20, X8)
        p.b(".blk_next")

        # --- BTYPE 1: Fixed Huffman ---
        p.label(".btype1")
        p.add_imm(X23, X27, INF_LENS_BUF)
        # 0..143 -> 8, 144..255 -> 9, 256..279 -> 7, 280..287 -> 8
        p.mov_imm(X3, 0)
        p.label(".f1")
        p.mov_imm(W4, 8)
        p.cmp_imm(X3, 144); p.blo(".f1s")
        p.mov_imm(W4, 9)
        p.cmp_imm(X3, 256); p.blo(".f1s")
        p.mov_imm(W4, 7)
        p.cmp_imm(X3, 280); p.blo(".f1s")
        p.mov_imm(W4, 8)
        p.label(".f1s")
        p.strb_reg(W4, X23, X3)
        p.add_imm(X3, X3, 1); p.cmp_imm(X3, 288); p.blo(".f1")
        p.add_imm(X0, X27, INF_LIT_TBL); p.mov(X1, X23); p.mov_imm(X2, 288); p.bl("_huff_build")
        # dist 0..31 -> 5
        p.mov(X0, X23); p.mov_imm(X1, 5); p.mov_imm(X2, 32); p.bl("memset")
        p.add_imm(X0, X27, INF_DST_TBL); p.mov(X1, X23); p.mov_imm(X2, 32); p.bl("_huff_build")
        p.b(".decode_huff")

        # --- BTYPE 2: Dynamic Huffman ---
        p.label(".btype2")
        p.mov(X0, X27); p.mov_imm(X1, 5); p.bl("_inf_read_bits"); p.add_imm(X23, X0, 257)  # hlit
        p.mov(X0, X27); p.mov_imm(X1, 5); p.bl("_inf_read_bits"); p.add_imm(X24, X0, 1)    # hdist
        p.mov(X0, X27); p.mov_imm(X1, 4); p.bl("_inf_read_bits"); p.add_imm(X25, X0, 4)    # hclen

        # Read hclen 3-bit code-length code lengths in CL_ORDER
        p.add_imm(X26, X27, INF_LENS_BUF)
        p.mov(X0, X26); p.mov_imm(X1, 0); p.mov_imm(X2, 32); p.bl("memset")
        p.str(X19, SP, 0)              # save dst_start!
        p.mov_imm(X19, 0)
        p.label(".cl_rd")
        p.cmp(X19, X25); p.bhs(".cl_bld")
        p.mov(X0, X27); p.mov_imm(X1, 3); p.bl("_inf_read_bits")
        p.adr(X1, lbl_cl_order)
        p.ldrb_reg(W2, X1, X19)
        p.strb_reg(W0, X26, X2)
        p.add_imm(X19, X19, 1); p.b(".cl_rd")

        p.label(".cl_bld")
        p.add_imm(X0, X27, INF_CL_TBL); p.mov(X1, X26); p.mov_imm(X2, 19); p.bl("_huff_build")

        # Decode hlit + hdist code lengths into INF_LENS_BUF[0..total-1]
        p.add(X25, X23, X24)           # total = hlit + hdist
        p.mov_imm(X19, 0)              # idx = 0
        p.label(".dl_loop")
        p.cmp(X19, X25); p.bhs(".dl_done")
        p.mov(X0, X27); p.add_imm(X1, X27, INF_CL_TBL); p.bl("_huff_decode")
        p.cmp_imm(X0, 0); p.blt(".err_pop")
        p.cmp_imm(X0, 16); p.bhs(".dl_rle")
        p.strb_reg(W0, X26, X19)
        p.add_imm(X19, X19, 1)
        p.b(".dl_loop")

        p.label(".dl_rle")
        p.cmp_imm(X0, 16); p.bne(".dl_17")
        p.cbz(X19, ".err_pop")
        p.sub_imm(X1, X19, 1); p.ldrb_reg(W2, X26, X1)  # prev len
        p.str(X2, SP, 8)
        p.mov(X0, X27); p.mov_imm(X1, 2); p.bl("_inf_read_bits")
        p.add_imm(X3, X0, 3)           # rep = 3..6
        p.ldr(X2, SP, 8); p.b(".dl_fill")

        p.label(".dl_17")
        p.cmp_imm(X0, 17); p.bne(".dl_18")
        p.mov(X0, X27); p.mov_imm(X1, 3); p.bl("_inf_read_bits")
        p.add_imm(X3, X0, 3); p.mov_imm(W2, 0); p.b(".dl_fill")

        p.label(".dl_18")
        p.mov(X0, X27); p.mov_imm(X1, 7); p.bl("_inf_read_bits")
        p.add_imm(X3, X0, 11); p.mov_imm(W2, 0)

        p.label(".dl_fill")
        p.cbz(X3, ".dl_loop")
        p.cmp(X19, X25); p.bhs(".err_pop")
        p.strb_reg(W2, X26, X19)
        p.add_imm(X19, X19, 1)
        p.sub_imm(X3, X3, 1)
        p.b(".dl_fill")

        p.label(".dl_done")
        p.ldr(X19, SP, 0)              # restore X19 = dst_start!
        p.add_imm(X0, X27, INF_LIT_TBL); p.mov(X1, X26); p.mov(X2, X23); p.bl("_huff_build")
        p.add_imm(X0, X27, INF_DST_TBL); p.add(X1, X26, X23); p.mov(X2, X24); p.bl("_huff_build")

        # --- Decode Huffman Symbols (Literals & LZ77 Back-references) ---
        p.label(".decode_huff")
        p.label(".h_sym")
        p.mov(X0, X27); p.add_imm(X1, X27, INF_LIT_TBL); p.bl("_huff_decode")
        p.cmp_imm(X0, 0); p.blt(".err")
        p.cmp_imm(X0, 256); p.bhs(".h_ctrl")
        p.cmp(X20, X21); p.bhs(".err")
        p.strb_post(W0, X20, 1)
        p.b(".h_sym")

        p.label(".h_ctrl")
        p.cmp_imm(X0, 256); p.beq(".blk_next")  # end of block!
        p.sub_imm(X23, X0, 257)        # len_idx 0..28
        p.cmp_imm(X23, 29); p.bhs(".err")
        p.adr(X1, lbl_len_base);  p.ldrh_reg(W24, X1, X23, scaled=True)  # base length
        p.adr(X1, lbl_len_extra); p.ldrb_reg(W1, X1, X23)                # extra bits
        p.cbz(W1, ".got_len")
        p.mov(X0, X27); p.bl("_inf_read_bits")
        p.add(X24, X24, X0)            # X24 = match length

        p.label(".got_len")
        p.mov(X0, X27); p.add_imm(X1, X27, INF_DST_TBL); p.bl("_huff_decode")
        p.cmp_imm(X0, 0); p.blt(".err")
        p.cmp_imm(X0, 30); p.bhs(".err")
        p.mov(X25, X0)
        p.adr(X1, lbl_dist_base);  p.ldrh_reg(W26, X1, X25, scaled=True)
        p.adr(X1, lbl_dist_extra); p.ldrb_reg(W1, X1, X25)
        p.cbz(W1, ".got_dist")
        p.mov(X0, X27); p.bl("_inf_read_bits")
        p.add(X26, X26, X0)            # X26 = distance

        p.label(".got_dist")
        # Bounds check: dst_cur - dist >= dst_start and dst_cur + len <= dst_end
        p.sub(X2, X20, X19)
        p.cmp(X26, X2); p.bhi(".err")
        p.add(X3, X20, X24)
        p.cmp(X3, X21); p.bhi(".err")
        # Byte-by-byte LZ77 copy (handles overlapping distance < length cleanly!)
        p.sub(X4, X20, X26)
        p.label(".lz_cpy")
        p.ldrb_post(W0, X4, 1)
        p.strb_post(W0, X20, 1)
        p.subs_imm(X24, X24, 1)
        p.bne(".lz_cpy")
        p.b(".h_sym")

        p.label(".blk_next")
        p.cbz(X22, ".blk_loop")

        p.sub(X0, X20, X19)
        p.b(".done")

        p.label(".err_pop")
        p.ldr(X19, SP, 0)
        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)

    # ==================================================================
    # gzip_decompress(src=X0, src_len=X1, dst=X2, dst_cap=X3) -> X0: len or -1
    # RFC 1952 gzip header parser (FEXTRA/FNAME/FCOMMENT/FHCRC) + RFC 1951 deflate_inflate!
    # ==================================================================
    with p.func("gzip_decompress"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)                 # cur
        p.add(X20, X0, X1)             # src_end
        p.mov(X21, X2)                 # dst
        p.mov(X22, X3)                 # dst_cap

        p.cmp_imm(X1, 18); p.blo(".err")
        p.ldrb(W4, X19, 0); p.cmp_imm(W4, 0x1F); p.bne(".err")
        p.ldrb(W4, X19, 1); p.cmp_imm(W4, 0x8B); p.bne(".err")
        p.ldrb(W4, X19, 2); p.cmp_imm(W4, 0x08); p.bne(".err")
        p.ldrb(W5, X19, 3)             # W5 = FLG
        p.add_imm(X19, X19, 10)        # skip 10-byte fixed header
        p.sub_imm(X6, X20, 8)          # payload end (before 8-byte CRC32+ISIZE trailer)

        # FEXTRA (bit 2 = 0x04)
        p.tbz(W5, 2, ".chk_fname")
        p.add_imm(X7, X19, 2); p.cmp(X7, X6); p.bhi(".err")
        p.ldrb(W8, X19, 0); p.ldrb(W9, X19, 1)
        p.orr(W8, W8, W9, "lsl", 8)
        p.add_imm(X19, X19, 2)
        p.add(X19, X19, X8)
        p.cmp(X19, X6); p.bhs(".err")

        # FNAME (bit 3 = 0x08): NUL-terminated original filename
        p.label(".chk_fname")
        p.tbz(W5, 3, ".chk_fcomment")
        p.label(".fn_loop")
        p.cmp(X19, X6); p.bhs(".err")
        p.ldrb_post(W8, X19, 1)
        p.cbnz(W8, ".fn_loop")

        # FCOMMENT (bit 4 = 0x10): NUL-terminated comment
        p.label(".chk_fcomment")
        p.tbz(W5, 4, ".chk_fhcrc")
        p.label(".fc_loop")
        p.cmp(X19, X6); p.bhs(".err")
        p.ldrb_post(W8, X19, 1)
        p.cbnz(W8, ".fc_loop")

        # FHCRC (bit 1 = 0x02): 2-byte header CRC16
        p.label(".chk_fhcrc")
        p.tbz(W5, 1, ".inflate")
        p.add_imm(X19, X19, 2)

        p.label(".inflate")
        p.cmp(X19, X6); p.bhs(".err")
        p.mov(X0, X19)
        p.sub(X1, X6, X19)
        p.mov(X2, X21)
        p.mov(X3, X22)
        p.bl("deflate_inflate")
        p.b(".done")

        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # _paeth(a=W0, b=W1, c=W2) -> W0: Paeth predictor (RFC 2083 §6.6)
    # ==================================================================
    with p.func("_paeth"):
        p.add(W3, W0, W1)
        p.sub(W3, W3, W2)              # p = a + b - c
        p.subs(W4, W3, W0); p.csneg(W4, W4, W4, "pl")  # pa = |p - a|
        p.subs(W5, W3, W1); p.csneg(W5, W5, W5, "pl")  # pb = |p - b|
        p.subs(W6, W3, W2); p.csneg(W6, W6, W6, "pl")  # pc = |p - c|
        p.cmp(W4, W5); p.bgt(".try_b")
        p.cmp(W4, W6); p.bgt(".ret_c")
        p.ret()                        # W0 = a
        p.label(".try_b")
        p.cmp(W5, W6); p.bgt(".ret_c")
        p.mov(W0, W1); p.ret()
        p.label(".ret_c")
        p.mov(W0, W2); p.ret()

    # ==================================================================
    # decode_png(src=X0, src_len=X1) -> X0: ptr to 32bpp pixels (0 on err), X1: w, X2: h
    # Allocates pixels in BUF_IMG_POOL[0..3MB] via ST_IMG_POOL_POS!
    # ==================================================================
    with p.func("decode_png"):
        # Stack: [0]=w, [8]=h, [16]=ctype, [24]=bpp, [32]=stride, [40]=dst_px, [48..56]=paeth tmp, [64]=ch_step(1 or 2)
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)
        p.mov(X19, X0)                 # cur
        p.add(X20, X0, X1)             # end
        p.cmp_imm(X1, 33); p.blo(".err")

        # Verify 8-byte PNG signature
        p.mov(X0, X19); p.adr(X1, lbl_png_sig); p.mov_imm(X2, 8); p.bl("memcmp")
        p.cbnz(X0, ".err")
        p.add_imm(X19, X19, 8)

        p.ldr(X21, STATE, ST_PTR_IMG_POOL)
        p.mov_imm(X9, IMG_TMP_IDAT); p.add(X22, X21, X9)  # idat_start
        p.mov(X23, X22)                                   # idat_cur
        p.mov_imm(X9, 0x7F000); p.add(X24, X22, X9)       # idat_limit

        p.str(XZR, SP, 0); p.str(XZR, SP, 8)

        # Parse PNG chunks
        p.label(".chk_loop")
        p.add_imm(X0, X19, 12); p.cmp(X0, X20); p.bhi(".chunks_done")
        # chunk_len = u32be
        p.ldr(W25, X19, 0); p.rev(W25, W25)
        # chunk_type = u32 (little-endian ASCII tag!)
        p.ldr(W26, X19, 4)
        p.add_imm(X19, X19, 8)
        p.add(X0, X19, X25); p.add_imm(X0, X0, 4); p.cmp(X0, X20); p.bhi(".err")

        # 'IHDR' = 0x52444849
        p.mov_imm(W1, 0x52444849); p.cmp(W26, W1); p.bne(".try_plte")
        p.cmp_imm(X25, 13); p.blo(".err")
        p.ldr(W0, X19, 0); p.rev(W0, W0); p.str(X0, SP, 0)  # w
        p.ldr(W1, X19, 4); p.rev(W1, W1); p.str(X1, SP, 8)  # h
        p.ldrb(W2, X19, 8)             # bit_depth: 8 or 16 (downshift MSB!)
        p.mov_imm(X5, 1); p.cmp_imm(W2, 8); p.beq(".bd_ok")
        p.mov_imm(X5, 2); p.cmp_imm(W2, 16); p.bne(".err")
        p.label(".bd_ok")
        p.str(X5, SP, 64)
        p.ldrb(W3, X19, 9); p.str(X3, SP, 16)               # color_type
        p.ldrb(W4, X19, 12)            # interlace (must be 0)
        p.cbnz(W4, ".err")
        p.b(".chk_next")

        # 'PLTE' = 0x45544C50
        p.label(".try_plte")
        p.mov_imm(W1, 0x45544C50); p.cmp(W26, W1); p.bne(".try_idat")
        p.mov_imm(X2, 768); p.cmp(X25, X2); p.csel(X2, X25, X2, "lo")
        p.mov_imm(X9, IMG_TMP_WORK + PNG_PLTE_BUF); p.add(X0, X21, X9)
        p.mov(X1, X19); p.bl("memcpy")
        p.b(".chk_next")

        # 'IDAT' = 0x54414449
        p.label(".try_idat")
        p.mov_imm(W1, 0x54414449); p.cmp(W26, W1); p.bne(".try_iend")
        p.add(X0, X23, X25); p.cmp(X0, X24); p.bhi(".err")
        p.mov(X0, X23); p.mov(X1, X19); p.mov(X2, X25); p.bl("memcpy")
        p.add(X23, X23, X25)
        p.b(".chk_next")

        # 'IEND' = 0x444E4549
        p.label(".try_iend")
        p.mov_imm(W1, 0x444E4549); p.cmp(W26, W1); p.beq(".chunks_done")

        p.label(".chk_next")
        p.add(X19, X19, X25)
        p.add_imm(X19, X19, 4)         # skip CRC32
        p.b(".chk_loop")

        p.label(".chunks_done")
        p.ldr(X19, SP, 0)              # w
        p.ldr(X20, SP, 8)              # h
        p.cbz(X19, ".err"); p.cbz(X20, ".err")
        p.cmp_imm(X19, 1024); p.bhi(".err")
        p.cmp_imm(X20, 1024); p.bhi(".err")

        # Determine bytes-per-pixel from color_type
        p.ldr(X0, SP, 16)
        p.mov_imm(X1, 1)               # 0=Gray, 3=Palette
        p.cmp_imm(X0, 0); p.beq(".got_bpp")
        p.cmp_imm(X0, 3); p.beq(".got_bpp")
        p.mov_imm(X1, 2); p.cmp_imm(X0, 4); p.beq(".got_bpp")  # GrayA
        p.mov_imm(X1, 3); p.cmp_imm(X0, 2); p.beq(".got_bpp")  # RGB
        p.mov_imm(X1, 4); p.cmp_imm(X0, 6); p.beq(".got_bpp")  # RGBA
        p.b(".err")

        p.label(".got_bpp")
        p.ldr(X5, SP, 64); p.mul(X1, X1, X5)  # 16-bit PNG doubles byte bpp for unfilter
        p.str(X1, SP, 24)              # bpp
        p.mul(X2, X19, X1); p.str(X2, SP, 32)  # stride = w * bpp

        # Validate zlib header (2 bytes) and inflate IDAT into IMG_TMP_RAW!
        p.sub(X24, X23, X22)           # idat_len
        p.cmp_imm(X24, 6); p.blo(".err")
        p.ldrb(W0, X22, 0); p.and_imm(W0, W0, 0xF); p.cmp_imm(W0, 8); p.bne(".err")
        p.add_imm(X0, X22, 2)
        p.sub_imm(X1, X24, 2)
        p.mov_imm(X9, IMG_TMP_RAW); p.add(X2, X21, X9)
        p.mov_imm(X3, 0xEF000)         # 956 KB raw scanline buffer
        p.bl("deflate_inflate")
        p.cmp_imm(X0, 0); p.blt(".err")

        # Expected raw size = h * (stride + 1)
        p.ldr(X25, SP, 32)             # stride
        p.add_imm(X1, X25, 1)
        p.mul(X1, X1, X20)
        p.cmp(X0, X1); p.blo(".err")

        # Reserve w * h * 4 bytes in BUF_IMG_POOL[0..3MB]
        p.mul(X2, X19, X20); p.lsl_imm(X2, X2, 2)
        p.ldr(X3, STATE, ST_IMG_POOL_POS)
        p.add(X4, X3, X2)
        p.mov_imm(X5, CAP_IMG_PIXELS)
        p.cmp(X4, X5); p.bhi(".err")
        p.str(X4, STATE, ST_IMG_POOL_POS)
        p.add(X26, X21, X3)            # X26 = dst 32bpp pixels
        p.str(X26, SP, 40)

        # Unfilter scanlines in-place inside IMG_TMP_RAW!
        p.mov_imm(X9, IMG_TMP_RAW); p.add(X22, X21, X9)  # cur row ptr (starts at filter byte)
        p.ldr(X24, SP, 24)             # bpp
        p.mov_imm(X27, 0)              # y = 0..h-1

        p.label(".uf_row")
        p.cmp(X27, X20); p.bhs(".convert_px")
        p.ldrb(W0, X22, 0)             # filter type 0..4
        p.add_imm(X23, X22, 1)         # row data[0..stride-1]
        p.cbz(W0, ".uf_next")          # filter 0 = None!

        p.mov_imm(X9, 0)               # x byte idx = 0..stride-1
        p.label(".uf_byte")
        p.cmp(X9, X25); p.bhs(".uf_next")
        # a (left) = row[x - bpp] if x >= bpp else 0
        p.mov_imm(W10, 0)
        p.cmp(X9, X24); p.blo(".uf_no_a")
        p.sub(X1, X9, X24); p.ldrb_reg(W10, X23, X1)
        p.label(".uf_no_a")
        # b (up) = prev_row[x] if y > 0 else 0 (prev_row = X23 - (stride + 1))
        p.mov_imm(W11, 0)
        p.mov_imm(W12, 0)              # c (up-left)
        p.cbz(X27, ".uf_apply")
        p.sub(X1, X23, X25); p.sub_imm(X1, X1, 1)  # prev_row
        p.ldrb_reg(W11, X1, X9)
        p.cmp(X9, X24); p.blo(".uf_apply")
        p.sub(X2, X9, X24); p.ldrb_reg(W12, X1, X2)

        p.label(".uf_apply")
        p.ldrb_reg(W13, X23, X9)       # raw byte
        p.cmp_imm(W0, 1); p.bne(".uf_f2")
        p.add(W13, W13, W10); p.b(".uf_st")
        p.label(".uf_f2")
        p.cmp_imm(W0, 2); p.bne(".uf_f3")
        p.add(W13, W13, W11); p.b(".uf_st")
        p.label(".uf_f3")
        p.cmp_imm(W0, 3); p.bne(".uf_f4")
        p.add(W1, W10, W11); p.lsr_imm(W1, W1, 1); p.add(W13, W13, W1); p.b(".uf_st")
        p.label(".uf_f4")
        p.str(X0, SP, 48); p.str(X9, SP, 56)
        p.mov(W0, W10); p.mov(W1, W11); p.mov(W2, W12); p.bl("_paeth")
        p.add(W13, W13, W0)
        p.ldr(X0, SP, 48); p.ldr(X9, SP, 56)

        p.label(".uf_st")
        p.strb_reg(W13, X23, X9)
        p.add_imm(X9, X9, 1); p.b(".uf_byte")

        p.label(".uf_next")
        p.add(X22, X23, X25)
        p.add_imm(X27, X27, 1)
        p.b(".uf_row")

        # Convert unfiltered scanlines -> 32bpp XRGB at X26!
        p.label(".convert_px")
        p.mov_imm(X9, IMG_TMP_RAW); p.add(X22, X21, X9)
        p.ldr(X23, SP, 16)             # color_type
        p.ldr(W24, STATE, ST_PAGE_BG)  # bg for alpha blending
        p.mov_imm(X9, IMG_TMP_WORK + PNG_PLTE_BUF); p.add(X25, X21, X9)  # palette
        p.ldr(X14, SP, 64)             # channel byte step (1 for 8-bit, 2 for 16-bit MSB!)
        p.mov_imm(X27, 0)              # y

        p.label(".cv_row")
        p.cmp(X27, X20); p.bhs(".ok")
        p.add_imm(X22, X22, 1)         # skip filter byte
        p.mov_imm(X9, 0)               # x = 0..w-1
        p.label(".cv_px")
        p.cmp(X9, X19); p.bhs(".cv_rnext")

        # Decode (R=W0, G=W1, B=W2, A=W3) by color_type (step=X14 skips LSB on 16-bit PNG!)
        p.mov_imm(W3, 255)
        p.cmp_imm(X23, 2); p.bne(".ct_rgba")
        p.ldrb(W0, X22, 0); p.add(X22, X22, X14)
        p.ldrb(W1, X22, 0); p.add(X22, X22, X14)
        p.ldrb(W2, X22, 0); p.add(X22, X22, X14); p.b(".pack")
        p.label(".ct_rgba")
        p.cmp_imm(X23, 6); p.bne(".ct_pal")
        p.ldrb(W0, X22, 0); p.add(X22, X22, X14)
        p.ldrb(W1, X22, 0); p.add(X22, X22, X14)
        p.ldrb(W2, X22, 0); p.add(X22, X22, X14)
        p.ldrb(W3, X22, 0); p.add(X22, X22, X14); p.b(".blend")
        p.label(".ct_pal")
        p.cmp_imm(X23, 3); p.bne(".ct_gray")
        p.ldrb_post(W4, X22, 1)
        p.add(X5, X4, X4, "lsl", 1)    # idx * 3
        p.add(X5, X25, X5)
        p.ldrb(W0, X5, 0); p.ldrb(W1, X5, 1); p.ldrb(W2, X5, 2); p.b(".pack")
        p.label(".ct_gray")
        p.ldrb(W0, X22, 0); p.add(X22, X22, X14); p.mov(W1, W0); p.mov(W2, W0)
        p.cmp_imm(X23, 4); p.bne(".pack")
        p.ldrb(W3, X22, 0); p.add(X22, X22, X14)

        # Pack as 0xTTRRGGBB where TT = (255 - alpha): 0=opaque, 255=transparent!
        # Enables true per-pixel alpha compositing over ANY card/surface background in render_frame!
        p.label(".blend")
        p.label(".pack")
        p.mov_imm(W4, 255); p.sub(W4, W4, W3)
        p.lsl_imm(W0, W0, 16)
        p.orr(W0, W0, W4, "lsl", 24)
        p.orr(W0, W0, W1, "lsl", 8)
        p.orr(W0, W0, W2)
        p.str_post(W0, X26, 4)
        p.add_imm(X9, X9, 1); p.b(".cv_px")

        p.label(".cv_rnext")
        p.add_imm(X27, X27, 1); p.b(".cv_row")

        p.label(".ok")
        p.ldr(X0, SP, 40)              # pixels ptr
        p.mov(X1, X19)                 # w
        p.mov(X2, X20)                 # h
        p.b(".done")

        p.label(".err")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov_imm(X2, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)

    # ==================================================================
    # Pure AArch64 Baseline DCT JPEG Decoder (ITU-T T.81 SOF0/SOF1, ZERO libjpeg!)
    # ==================================================================
    # _jpg_bits(work=X0, nbits=X1) -> X0: nbits MSB-first with 0xFF 0x00 unstuffing
    with p.func("_jpg_bits"):
        p.cbz(X1, ".zero")
        p.ldr(X2, X0, J_BB); p.ldr(X3, X0, J_BC)
        p.ldr(X4, X0, J_CUR); p.ldr(X5, X0, J_END)
        p.label(".fill")
        p.cmp(X3, X1); p.bhs(".have")
        p.mov_imm(W6, 0)
        p.cmp(X4, X5); p.bhs(".push")
        p.ldrb_post(W6, X4, 1)
        p.cmp_imm(W6, 0xFF); p.bne(".push")
        p.cmp(X4, X5); p.bhs(".push")
        p.ldrb(W7, X4, 0)
        p.cbnz(W7, ".marker")
        p.add_imm(X4, X4, 1); p.b(".push")  # consume stuffed 0x00!
        p.label(".marker")
        p.sub_imm(X4, X4, 1); p.mov_imm(W6, 0)  # leave marker unread; pad 0
        p.label(".push")
        p.orr(X2, X6, X2, "lsl", 8)
        p.add_imm(X3, X3, 8); p.b(".fill")
        p.label(".have")
        p.sub(X3, X3, X1)
        p.lsr(X6, X2, X3)
        p.mov_imm(X7, 1); p.lsl(X7, X7, X1); p.sub_imm(X7, X7, 1)
        p.and_(X6, X6, X7)
        p.str(X2, X0, J_BB); p.str(X3, X0, J_BC); p.str(X4, X0, J_CUR)
        p.mov(X0, X6); p.ret()
        p.label(".zero")
        p.mov_imm(X0, 0); p.ret()

    # _jpg_huff(work=X0, tbl=X1) -> X0: symbol (0..255) or -1
    with p.func("_jpg_huff"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0); p.mov(X20, X1)
        p.mov_imm(X21, 0); p.mov_imm(X22, 0); p.mov_imm(X23, 0); p.mov_imm(X24, 0)
        p.label(".loop")
        p.mov(X0, X19); p.mov_imm(X1, 1); p.bl("_jpg_bits")
        p.orr(X21, X0, X21, "lsl", 1)
        p.ldrh_reg(W2, X20, X24, scaled=True)
        p.add(X3, X22, X2)
        p.cmp(X21, X3); p.bge(".next")
        p.sub(X4, X21, X22); p.add(X4, X4, X23)
        p.add_imm(X5, X20, 32); p.ldrb_reg(W0, X5, X4)
        p.b(".done")
        p.label(".next")
        p.add(X23, X23, X2); p.add(X22, X22, X2); p.lsl_imm(X22, X22, 1)
        p.add_imm(X24, X24, 1); p.cmp_imm(X24, 16); p.blo(".loop")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # _jpg_dec_blk(work=X0, comp=X1, out64=X2) -> X0: 0 ok, -1 err
    with p.func("_jpg_dec_blk"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)
        p.add_imm(X22, X19, J_BLK)     # s32 blk[64]
        p.mov(X0, X22); p.mov_imm(X1, 0); p.mov_imm(X2, 256); p.bl("memset")
        # qtab = work + J_QTAB + comp.qt * 64
        p.ldr(W0, X20, 12); p.add_imm(X23, X19, J_QTAB); p.add(X23, X23, X0, "lsl", 6)
        # DC symbol from dc_tbl = work + J_HTAB + dc_t * 512
        p.ldr(W1, X20, 16); p.add_imm(X2, X19, J_HTAB); p.add(X1, X2, X1, "lsl", 9)
        p.mov(X0, X19); p.bl("_jpg_huff")
        p.cmp_imm(X0, 0); p.blt(".err"); p.cmp_imm(X0, 15); p.bhi(".err")
        p.mov(X24, X0)
        p.mov_imm(X0, 0); p.cbz(X24, ".dc_ext")
        p.mov(X0, X19); p.mov(X1, X24); p.bl("_jpg_bits")
        p.sub_imm(X1, X24, 1); p.mov_imm(X2, 1); p.lsl(X2, X2, X1)  # 1 << (s-1)
        p.cmp(X0, X2); p.bge(".dc_ext")
        p.mov_imm(X2, 1); p.lsl(X2, X2, X24); p.sub_imm(X2, X2, 1); p.sub(X0, X0, X2)
        p.label(".dc_ext")
        p.ldrsw(X1, X20, 24); p.add(X1, X1, X0); p.str(W1, X20, 24)
        p.ldrb(W2, X23, 0); p.mul(W1, W1, W2); p.str(W1, X22, 0)

        # AC loop k = 1..63 using ac_tbl = work + J_HTAB + (4 + ac_t) * 512
        p.ldr(W1, X20, 20); p.add_imm(X1, X1, 4)
        p.add_imm(X25, X19, J_HTAB); p.add(X25, X25, X1, "lsl", 9)
        p.mov_imm(X26, 1)
        p.label(".ac_loop")
        p.cmp_imm(X26, 64); p.bhs(".do_idct")
        p.mov(X0, X19); p.mov(X1, X25); p.bl("_jpg_huff")
        p.cmp_imm(X0, 0); p.blt(".err")
        p.cbz(X0, ".do_idct")          # EOB!
        p.lsr_imm(X27, X0, 4)          # run
        p.and_imm(X24, X0, 0xF)        # size
        p.cbnz(X24, ".ac_val")
        p.cmp_imm(X27, 15); p.bne(".do_idct")
        p.add_imm(X26, X26, 16); p.b(".ac_loop")
        p.label(".ac_val")
        p.add(X26, X26, X27)
        p.cmp_imm(X26, 64); p.bhs(".do_idct")
        p.mov(X0, X19); p.mov(X1, X24); p.bl("_jpg_bits")
        p.sub_imm(X1, X24, 1); p.mov_imm(X2, 1); p.lsl(X2, X2, X1)
        p.cmp(X0, X2); p.bge(".ac_st")
        p.mov_imm(X2, 1); p.lsl(X2, X2, X24); p.sub_imm(X2, X2, 1); p.sub(X0, X0, X2)
        p.label(".ac_st")
        p.ldrb_reg(W2, X23, X26); p.mul(W0, W0, W2)
        p.adr(X3, lbl_jpg_zz); p.ldrb_reg(W4, X3, X26)
        p.str_reg(W0, X22, X4, scaled=True)
        p.add_imm(X26, X26, 1); p.b(".ac_loop")

        # 2-Pass Separable Exact Integer 8x8 IDCT (64-bit accumulators -> zero overflow!)
        p.label(".do_idct")
        p.add_imm(X23, X19, J_TMP)     # s32 tmp[64]
        p.adr(X24, lbl_jpg_idct)       # s16 T[8][8]
        # Pass 1: rows y=0..7, x=0..7 -> tmp[y*8+x] = (sum_u blk[y*8+u]*T[u*8+x] + 512) >> 10
        p.mov_imm(X9, 0)
        p.label(".p1_y")
        p.mov_imm(X10, 0)
        p.label(".p1_x")
        p.mov_imm(X11, 0); p.mov_imm(X12, 0)  # sum, u
        p.label(".p1_u")
        p.add(X0, X12, X9, "lsl", 3); p.add(X0, X22, X0, "lsl", 2); p.ldrsw(X1, X0, 0)
        p.add(X0, X10, X12, "lsl", 3); p.add(X0, X24, X0, "lsl", 1); p.ldrsh(X2, X0, 0)
        p.madd(X11, X1, X2, X11)
        p.add_imm(X12, X12, 1); p.cmp_imm(X12, 8); p.blo(".p1_u")
        p.add_imm(X11, X11, 512); p.asr_imm(X11, X11, 10)
        p.add(X0, X10, X9, "lsl", 3); p.str_reg(W11, X23, X0, scaled=True)
        p.add_imm(X10, X10, 1); p.cmp_imm(X10, 8); p.blo(".p1_x")
        p.add_imm(X9, X9, 1); p.cmp_imm(X9, 8); p.blo(".p1_y")

        # Pass 2: cols y=0..7, x=0..7 -> out[y*8+x] = clamp(((sum_v tmp[v*8+x]*T[v*8+y] + 2048) >> 12) + 128)
        p.mov_imm(X9, 0)
        p.label(".p2_y")
        p.mov_imm(X10, 0)
        p.label(".p2_x")
        p.mov_imm(X11, 0); p.mov_imm(X12, 0)  # sum, v
        p.label(".p2_v")
        p.add(X0, X10, X12, "lsl", 3); p.add(X0, X23, X0, "lsl", 2); p.ldrsw(X1, X0, 0)
        p.add(X0, X9, X12, "lsl", 3); p.add(X0, X24, X0, "lsl", 1); p.ldrsh(X2, X0, 0)
        p.madd(X11, X1, X2, X11)
        p.add_imm(X12, X12, 1); p.cmp_imm(X12, 8); p.blo(".p2_v")
        p.add_imm(X11, X11, 2048); p.asr_imm(X11, X11, 12); p.add_imm(X11, X11, 128)
        p.cmp_imm(X11, 0); p.csel(X11, XZR, X11, "lt")
        p.mov_imm(X0, 255); p.cmp(X11, X0); p.csel(X11, X0, X11, "gt")
        p.add(X0, X10, X9, "lsl", 3); p.strb_reg(W11, X21, X0)
        p.add_imm(X10, X10, 1); p.cmp_imm(X10, 8); p.blo(".p2_x")
        p.add_imm(X9, X9, 1); p.cmp_imm(X9, 8); p.blo(".p2_y")

        p.mov_imm(X0, 0); p.b(".done")
        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27])

    # ==================================================================
    # decode_jpeg(src=X0, src_len=X1) -> X0: ptr to 32bpp pixels (0 on err), X1: w, X2: h
    # Supports Baseline/Sequential SOF0/SOF1, Grayscale/4:4:4/4:2:2/4:2:0, DRI restarts!
    # ==================================================================
    with p.func("decode_jpeg"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)
        p.mov(X19, X0); p.add(X20, X0, X1)
        p.cmp_imm(X1, 16); p.blo(".err")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, 0xFF); p.bne(".err")
        p.ldrb(W0, X19, 1); p.cmp_imm(W0, 0xD8); p.bne(".err")
        p.add_imm(X19, X19, 2)

        p.ldr(X27, STATE, ST_PTR_IMG_POOL)
        p.mov_imm(X9, IMG_TMP_WORK); p.add(X27, X27, X9)
        p.mov(X0, X27); p.mov_imm(X1, 0); p.mov_imm(X2, 0x1800); p.bl("memset")
        p.str(X20, X27, J_END)

        # ---- Parse JPEG Markers until SOS (0xDA) ----
        p.label(".mk_loop")
        p.add_imm(X0, X19, 2); p.cmp(X0, X20); p.bhi(".err")
        p.ldrb_post(W0, X19, 1); p.cmp_imm(W0, 0xFF); p.bne(".err")
        p.label(".mk_ff")
        p.cmp(X19, X20); p.bhs(".err")
        p.ldrb_post(W21, X19, 1); p.cmp_imm(W21, 0xFF); p.beq(".mk_ff")
        p.cbz(W21, ".mk_loop"); p.cmp_imm(W21, 0xD9); p.beq(".err")
        p.cmp_imm(W21, 0xD8); p.beq(".mk_loop")
        p.sub_imm(W0, W21, 0xD0); p.cmp_imm(W0, 7); p.bls(".mk_loop")
        # Read 2-byte big-endian segment length
        p.add_imm(X0, X19, 2); p.cmp(X0, X20); p.bhi(".err")
        p.ldrb(W0, X19, 0); p.ldrb(W1, X19, 1); p.orr(W22, W1, W0, "lsl", 8)
        p.cmp_imm(W22, 2); p.blo(".err")
        p.add(X23, X19, X22); p.cmp(X23, X20); p.bhi(".err")  # seg_end
        p.add_imm(X24, X19, 2)         # seg_data

        # DQT (0xDB)
        p.cmp_imm(W21, 0xDB); p.bne(".mk_sof")
        p.label(".dqt_l")
        p.cmp(X24, X23); p.bhs(".mk_next")
        p.ldrb_post(W0, X24, 1)
        p.lsr_imm(W1, W0, 4); p.cbz(W1, ".dqt8")
        p.add_imm(X24, X24, 128); p.b(".dqt_l")  # skip 16-bit DQT
        p.label(".dqt8")
        p.add_imm(X2, X24, 64); p.cmp(X2, X23); p.bhi(".err")
        p.and_imm(X0, X0, 3); p.add_imm(X1, X27, J_QTAB); p.add(X0, X1, X0, "lsl", 6)
        p.mov(X1, X24); p.mov_imm(X2, 64); p.bl("memcpy")
        p.add_imm(X24, X24, 64); p.b(".dqt_l")

        # SOF0 (0xC0) or SOF1 (0xC1)
        p.label(".mk_sof")
        p.cmp_imm(W21, 0xC2); p.beq(".err")  # Progressive JPEG not supported -> clean fallback
        p.cmp_imm(W21, 0xC0); p.beq(".do_sof")
        p.cmp_imm(W21, 0xC1); p.bne(".mk_dht")
        p.label(".do_sof")
        p.add_imm(X0, X24, 6); p.cmp(X0, X23); p.bhi(".err")
        p.ldrb(W0, X24, 0); p.cmp_imm(W0, 8); p.bne(".err")
        p.ldrb(W0, X24, 1); p.ldrb(W1, X24, 2); p.orr(W2, W1, W0, "lsl", 8); p.str(X2, X27, J_H)
        p.ldrb(W0, X24, 3); p.ldrb(W1, X24, 4); p.orr(W3, W1, W0, "lsl", 8); p.str(X3, X27, J_W)
        p.ldrb(W4, X24, 5); p.str(X4, X27, J_NCOMP)
        p.cmp_imm(X3, 1); p.blo(".err"); p.cmp_imm(X3, 1024); p.bhi(".err")
        p.cmp_imm(X2, 1); p.blo(".err"); p.cmp_imm(X2, 1024); p.bhi(".err")
        p.cmp_imm(X4, 1); p.beq(".sof_nc_ok"); p.cmp_imm(X4, 3); p.bne(".err")
        p.label(".sof_nc_ok")
        p.add_imm(X24, X24, 6)
        p.mov_imm(X5, 1); p.mov_imm(X6, 1)  # max_h, max_v
        p.mov_imm(X7, 0)
        p.label(".sof_c")
        p.cmp(X7, X4); p.bhs(".sof_end")
        p.add_imm(X0, X24, 3); p.cmp(X0, X23); p.bhi(".err")
        p.add_imm(X8, X27, J_COMP); p.add(X8, X8, X7, "lsl", 5)
        p.ldrb(W0, X24, 0); p.str(W0, X8, 0)           # id
        p.ldrb(W1, X24, 1)
        p.lsr_imm(W2, W1, 4); p.and_imm(W3, W1, 0xF)   # hs, vs
        p.cmp_imm(W2, 1); p.blo(".err"); p.cmp_imm(W2, 2); p.bhi(".err")
        p.cmp_imm(W3, 1); p.blo(".err"); p.cmp_imm(W3, 2); p.bhi(".err")
        p.str(W2, X8, 4); p.str(W3, X8, 8)
        p.cmp(X2, X5); p.csel(X5, X2, X5, "hi")
        p.cmp(X3, X6); p.csel(X6, X3, X6, "hi")
        p.ldrb(W0, X24, 2); p.and_imm(W0, W0, 3); p.str(W0, X8, 12)  # qt
        p.add_imm(X24, X24, 3); p.add_imm(X7, X7, 1); p.b(".sof_c")
        p.label(".sof_end")
        p.str(X5, X27, J_MAXH); p.str(X6, X27, J_MAXV)
        p.lsl_imm(X5, X5, 3); p.str(X5, X27, J_MCUW)
        p.lsl_imm(X6, X6, 3); p.str(X6, X27, J_MCUH)
        p.b(".mk_next")

        # DHT (0xC4)
        p.label(".mk_dht")
        p.cmp_imm(W21, 0xC4); p.bne(".mk_dri")
        p.label(".dht_l")
        p.add_imm(X0, X24, 17); p.cmp(X0, X23); p.bhi(".mk_next")
        p.ldrb_post(W0, X24, 1)
        p.lsr_imm(W1, W0, 4); p.and_imm(W1, W1, 1)     # tc (0=DC, 1=AC)
        p.and_imm(W2, W0, 3)                           # th (0..3)
        p.orr(W1, W2, W1, "lsl", 2)                    # idx 0..7
        p.add_imm(X25, X27, J_HTAB); p.add(X25, X25, X1, "lsl", 9)
        p.mov_imm(X26, 0); p.mov_imm(X9, 0)            # total, i
        p.label(".dht_cnt")
        p.ldrb_post(W0, X24, 1)
        p.strh_reg(W0, X25, X9, scaled=True)
        p.add(X26, X26, X0)
        p.add_imm(X9, X9, 1); p.cmp_imm(X9, 16); p.blo(".dht_cnt")
        p.cmp_imm(X26, 256); p.bhi(".err")
        p.add(X0, X24, X26); p.cmp(X0, X23); p.bhi(".err")
        p.add_imm(X0, X25, 32); p.mov(X1, X24); p.mov(X2, X26); p.bl("memcpy")
        p.add(X24, X24, X26); p.b(".dht_l")

        # DRI (0xDD)
        p.label(".mk_dri")
        p.cmp_imm(W21, 0xDD); p.bne(".mk_sos")
        p.add_imm(X0, X24, 2); p.cmp(X0, X23); p.bhi(".err")
        p.ldrb(W0, X24, 0); p.ldrb(W1, X24, 1); p.orr(W0, W1, W0, "lsl", 8)
        p.str(X0, X27, J_DRI)
        p.b(".mk_next")

        # SOS (0xDA)
        p.label(".mk_sos")
        p.cmp_imm(W21, 0xDA); p.bne(".mk_next")
        p.ldr(X4, X27, J_NCOMP); p.cbz(X4, ".err")
        p.ldrb_post(W5, X24, 1); p.cmp(X5, X4); p.bne(".err")
        p.mov_imm(X6, 0)
        p.label(".sos_c")
        p.cmp(X6, X5); p.bhs(".sos_go")
        p.add_imm(X0, X24, 2); p.cmp(X0, X23); p.bhi(".err")
        p.ldrb_post(W0, X24, 1); p.ldrb_post(W1, X24, 1)
        p.mov_imm(X7, 0)
        p.label(".sos_m")
        p.cmp(X7, X4); p.bhs(".sos_n")
        p.add_imm(X8, X27, J_COMP); p.add(X8, X8, X7, "lsl", 5)
        p.ldr(W2, X8, 0); p.cmp(W2, W0); p.bne(".sos_m2")
        p.lsr_imm(W3, W1, 4); p.and_imm(W3, W3, 3); p.str(W3, X8, 16)
        p.and_imm(W3, W1, 3); p.str(W3, X8, 20); p.b(".sos_n")
        p.label(".sos_m2")
        p.add_imm(X7, X7, 1); p.b(".sos_m")
        p.label(".sos_n")
        p.add_imm(X6, X6, 1); p.b(".sos_c")

        p.label(".mk_next")
        p.mov(X19, X23); p.b(".mk_loop")

        # ---- Entropy Decode & Rasterize MCUs ----
        p.label(".sos_go")
        p.str(X23, X27, J_CUR)
        p.ldr(X19, X27, J_W); p.ldr(X20, X27, J_H)
        p.mul(X2, X19, X20); p.lsl_imm(X2, X2, 2)
        p.ldr(X3, STATE, ST_IMG_POOL_POS); p.add(X4, X3, X2)
        p.mov_imm(X5, CAP_IMG_PIXELS); p.cmp(X4, X5); p.bhi(".err")
        p.str(X4, STATE, ST_IMG_POOL_POS)
        p.ldr(X6, STATE, ST_PTR_IMG_POOL); p.add(X6, X6, X3); p.str(X6, X27, J_DST)
        p.ldr(X0, X27, J_DRI); p.str(X0, X27, J_RST)

        p.mov_imm(X21, 0)              # my = 0..h-1 step mcu_h
        p.label(".mcu_y")
        p.cmp(X21, X20); p.bhs(".ok")
        p.mov_imm(X22, 0)              # mx = 0..w-1 step mcu_w
        p.label(".mcu_x")
        p.cmp(X22, X19); p.bhs(".mcu_yn")

        # Handle DRI restart marker if J_DRI > 0 and J_RST == 0
        p.ldr(X0, X27, J_DRI); p.cbz(X0, ".mcu_dec")
        p.ldr(X1, X27, J_RST); p.cbnz(X1, ".mcu_dr")
        p.str(X0, X27, J_RST)
        p.str(XZR, X27, J_BB); p.str(XZR, X27, J_BC)
        p.add_imm(X2, X27, J_COMP)
        p.str(WZR, X2, 24); p.str(WZR, X2, 56); p.str(WZR, X2, 88)
        p.ldr(X2, X27, J_CUR); p.ldr(X3, X27, J_END)
        p.label(".rst_sk")
        p.cmp(X2, X3); p.bhs(".rst_st")
        p.ldrb(W4, X2, 0); p.cmp_imm(W4, 0xFF); p.bne(".rst_st")
        p.add_imm(X2, X2, 1); p.cmp(X2, X3); p.bhs(".rst_st")
        p.ldrb(W4, X2, 0); p.cmp_imm(W4, 0xFF); p.beq(".rst_sk")
        p.sub_imm(W4, W4, 0xD0); p.cmp_imm(W4, 7); p.bhi(".rst_bk")
        p.add_imm(X2, X2, 1); p.b(".rst_st")
        p.label(".rst_bk")
        p.sub_imm(X2, X2, 1)
        p.label(".rst_st")
        p.str(X2, X27, J_CUR)
        p.label(".mcu_dr")
        p.ldr(X1, X27, J_RST); p.sub_imm(X1, X1, 1); p.str(X1, X27, J_RST)

        # Decode all blocks in current MCU
        p.label(".mcu_dec")
        p.mov_imm(X23, 0)              # c = 0..ncomp-1
        p.label(".c_loop")
        p.ldr(X0, X27, J_NCOMP); p.cmp(X23, X0); p.bhs(".mcu_emit")
        p.add_imm(X24, X27, J_COMP); p.add(X24, X24, X23, "lsl", 5)
        p.ldr(W25, X24, 4); p.ldr(W26, X24, 8)  # hs, vs
        p.mul(X9, X25, X26)            # total blocks for comp c (1..4)
        p.str(X9, SP, 0)
        p.mov_imm(X9, 0)               # blk idx 0..hs*vs-1
        p.label(".b_loop")
        p.ldr(X10, SP, 0); p.cmp(X9, X10); p.bhs(".c_next")
        p.str(X9, SP, 8)
        p.add_imm(X2, X27, J_MPIX); p.add(X2, X2, X23, "lsl", 8); p.add(X2, X2, X9, "lsl", 6)
        p.mov(X0, X27); p.mov(X1, X24); p.bl("_jpg_dec_blk")
        p.ldr(X9, SP, 8)
        p.add_imm(X9, X9, 1); p.b(".b_loop")
        p.label(".c_next")
        p.add_imm(X23, X23, 1); p.b(".c_loop")

        # Rasterize MCU (py=0..mcu_h-1, px=0..mcu_w-1) into 32bpp XRGB at J_DST!
        p.label(".mcu_emit")
        p.ldr(X23, X27, J_DST)
        p.ldr(X24, X27, J_MCUH); p.ldr(X25, X27, J_MCUW)
        p.ldr(X26, X27, J_NCOMP)
        p.mov_imm(X9, 0)               # py
        p.label(".py_l")
        p.cmp(X9, X24); p.bhs(".mcu_xn")
        p.add(X10, X21, X9); p.cmp(X10, X20); p.bhs(".mcu_xn")
        p.mul(X11, X10, X19); p.add(X11, X23, X11, "lsl", 2)  # dst row base
        p.mov_imm(X12, 0)              # px
        p.label(".px_l")
        p.cmp(X12, X25); p.bhs(".py_n")
        p.add(X13, X22, X12); p.cmp(X13, X19); p.bhs(".py_n")

        # Helper inline sample for comp c in {0,1,2}:
        def sample_comp(c_idx: int, out_w):
            # comp ptr = X27 + J_COMP + c*32; sx = px>>1 if hs < max_h else px; sy = py>>1 if vs < max_v else py
            p.ldr(W0, X27, J_COMP + c_idx * 32 + 4)  # hs
            p.ldr(W1, X27, J_COMP + c_idx * 32 + 8)  # vs
            p.ldr(W2, X27, J_MAXH); p.lsr_imm(X3, X12, 1); p.cmp(W0, W2); p.csel(X3, X3, X12, "lo")  # sx
            p.ldr(W2, X27, J_MAXV); p.lsr_imm(X4, X9, 1);  p.cmp(W1, W2); p.csel(X4, X4, X9, "lo")   # sy
            p.lsr_imm(X5, X3, 3); p.lsr_imm(X6, X4, 3)  # bx, by
            p.madd(X5, X6, X0, X5)                      # blk = by*hs + bx
            p.and_imm(X3, X3, 7); p.and_imm(X4, X4, 7)
            p.orr(X3, X3, X4, "lsl", 3)                 # (sy&7)*8 + (sx&7)
            p.add(X5, X3, X5, "lsl", 6)                 # blk*64 + off
            p.add_imm(X6, X27, J_MPIX + c_idx * 256)
            p.ldrb_reg(out_w, X6, X5)

        sample_comp(0, W14)            # W14 = Y
        p.cmp_imm(X26, 1); p.bne(".do_ycc")
        p.mov(W0, W14); p.mov(W1, W14); p.mov(W2, W14); p.b(".px_pack")

        p.label(".do_ycc")
        sample_comp(1, W15); p.sub_imm(X15, X15, 128)  # Cb - 128
        p.str(X15, SP, 16)
        sample_comp(2, W16); p.sub_imm(X16, X16, 128)  # Cr - 128
        p.ldr(X15, SP, 16)
        # R = clamp(Y + ((91881*Cr + 32768) >> 16))
        p.mov_imm(X0, 91881); p.mul(X0, X0, X16); p.add_imm(X0, X0, 32768)
        p.asr_imm(X0, X0, 16); p.add(X0, X14, X0)
        p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt")
        p.mov_imm(X7, 255); p.cmp(X0, X7); p.csel(X0, X7, X0, "gt")
        # G = clamp(Y - ((22554*Cb + 46802*Cr + 32768) >> 16))
        p.mov_imm(X1, 22554); p.mul(X1, X1, X15)
        p.mov_imm(X2, 46802); p.madd(X1, X2, X16, X1); p.add_imm(X1, X1, 32768)
        p.asr_imm(X1, X1, 16); p.sub(X1, X14, X1)
        p.cmp_imm(X1, 0); p.csel(X1, XZR, X1, "lt")
        p.cmp(X1, X7); p.csel(X1, X7, X1, "gt")
        # B = clamp(Y + ((116130*Cb + 32768) >> 16))
        p.mov_imm(X2, 116130); p.mul(X2, X2, X15); p.add_imm(X2, X2, 32768)
        p.asr_imm(X2, X2, 16); p.add(X2, X14, X2)
        p.cmp_imm(X2, 0); p.csel(X2, XZR, X2, "lt")
        p.cmp(X2, X7); p.csel(X2, X7, X2, "gt")

        p.label(".px_pack")
        p.lsl_imm(W0, W0, 16); p.orr(W0, W0, W1, "lsl", 8); p.orr(W0, W0, W2)
        p.str_reg(W0, X11, X13, scaled=True)
        p.add_imm(X12, X12, 1); p.b(".px_l")

        p.label(".py_n")
        p.add_imm(X9, X9, 1); p.b(".py_l")

        p.label(".mcu_xn")
        p.ldr(X0, X27, J_MCUW); p.add(X22, X22, X0); p.b(".mcu_x")
        p.label(".mcu_yn")
        p.ldr(X0, X27, J_MCUH); p.add(X21, X21, X0); p.b(".mcu_y")

        p.label(".ok")
        p.ldr(X0, X27, J_DST); p.mov(X1, X19); p.mov(X2, X20); p.b(".done")
        p.label(".err")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov_imm(X2, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)

    # ==================================================================
    # decode_bmp(src=X0, src_len=X1) -> X0: ptr to 32bpp pixels (0 on err), X1: w, X2: h
    # Supports 24-bit and 32-bit uncompressed Windows BMP (bottom-up and top-down).
    # ==================================================================
    with p.func("decode_bmp"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0); p.mov(X20, X1)
        p.cmp_imm(X20, 54); p.blo(".err")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord("B")); p.bne(".err")
        p.ldrb(W0, X19, 1); p.cmp_imm(W0, ord("M")); p.bne(".err")

        # Unaligned-safe u32/s32 header reads
        p.ldr(W21, X19, 10)            # pixel_offset
        p.ldrsw(X22, X19, 18)          # width
        p.ldrsw(X23, X19, 22)          # signed height (<0 = top-down)
        p.mov_imm(X24, 0)              # top_down = 0
        p.cmp_imm(X23, 0); p.bge(".h_pos")
        p.neg(X23, X23); p.mov_imm(X24, 1)
        p.label(".h_pos")
        p.cmp_imm(X22, 1); p.blt(".err"); p.cmp_imm(X22, 1024); p.bgt(".err")
        p.cmp_imm(X23, 1); p.blt(".err"); p.cmp_imm(X23, 1024); p.bgt(".err")

        p.ldrh(W25, X19, 28)           # bpp (24 or 32)
        p.cmp_imm(W25, 24); p.beq(".bpp_ok")
        p.cmp_imm(W25, 32); p.bne(".err")
        p.label(".bpp_ok")
        p.lsr_imm(X25, X25, 3)         # bytes per pixel (3 or 4)

        # Row stride in BMP is padded to 4-byte multiple: ((w * bytes_pp + 3) & ~3)
        p.mul(X9, X22, X25); p.add_imm(X9, X9, 3); p.and_imm(X9, X9, ~3 & 0xFFFFFFFF)
        p.mul(X10, X9, X23); p.add(X10, X10, X21)
        p.cmp(X10, X20); p.bhi(".err")

        # Reserve w * h * 4 bytes in BUF_IMG_POOL
        p.mul(X2, X22, X23); p.lsl_imm(X2, X2, 2)
        p.ldr(X3, STATE, ST_IMG_POOL_POS)
        p.add(X4, X3, X2)
        p.mov_imm(X5, CAP_IMG_PIXELS); p.cmp(X4, X5); p.bhi(".err")
        p.str(X4, STATE, ST_IMG_POOL_POS)
        p.ldr(X6, STATE, ST_PTR_IMG_POOL)
        p.add(X6, X6, X3)              # X6 = dst pixels base

        p.add(X7, X19, X21)            # X7 = src pixel data
        p.mov_imm(X10, 0)              # dst y = 0..h-1
        p.label(".yloop")
        p.cmp(X10, X23); p.bhs(".ok")
        # src_y = y if top_down else (h - 1 - y)
        p.sub(X11, X23, X10); p.sub_imm(X11, X11, 1)
        p.cmp_imm(X24, 0); p.csel(X11, X10, X11, "ne")
        p.mul(X12, X11, X9); p.add(X12, X7, X12)      # src row ptr
        p.mul(X13, X10, X22); p.add(X13, X6, X13, "lsl", 2)  # dst row ptr

        p.mov_imm(X14, 0)              # x
        p.label(".xloop")
        p.cmp(X14, X22); p.bhs(".ynext")
        # BMP stores B, G, R (, A)
        p.ldrb(W0, X12, 0)             # B
        p.ldrb(W1, X12, 1)             # G
        p.ldrb(W2, X12, 2)             # R
        p.add(X12, X12, X25)
        p.lsl_imm(W2, W2, 16)
        p.orr(W2, W2, W1, "lsl", 8)
        p.orr(W2, W2, W0)
        p.str_post(W2, X13, 4)
        p.add_imm(X14, X14, 1); p.b(".xloop")

        p.label(".ynext")
        p.add_imm(X10, X10, 1); p.b(".yloop")

        p.label(".ok")
        p.mov(X0, X6); p.mov(X1, X22); p.mov(X2, X23); p.b(".done")
        p.label(".err")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov_imm(X2, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # _img_fetch_remote(url=X0, dst_buf=X1, dst_cap=X2) -> X0: body_len (0 on err)
    # Fetches a remote http:// or https:// image over raw TCP / pure AArch64 TLS 1.3
    # without disturbing BUF_HTTP_BODY or html_parse_and_layout state!
    # ==================================================================
    with p.func("_img_fetch_remote"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)
        p.mov(X19, X0)                 # resolved url
        p.mov(X20, X1)                 # dst_buf (IMG_TMP_FILE)
        p.mov(X21, X2)                 # dst_cap

        p.ldr(X22, STATE, ST_PTR_IMG_POOL)
        p.mov_imm(X9, IMG_TMP_WORK + 0x1000); p.add(X23, X22, X9)  # save area (60 KB free!)

        # Save BUF_SCRATCH[0..4095], BUF_URL[0..1023], BUF_HOST[0..511], BUF_PATH[0..1023], X.509 cert metadata, scheme, port
        p.mov(X0, X23); p.ldr(X1, STATE, ST_PTR_SCRATCH); p.mov_imm(X2, 4096); p.bl("memcpy")
        p.add_imm(X0, X23, 4096); p.ldr(X1, STATE, ST_PTR_URL);  p.mov_imm(X2, 1024); p.bl("memcpy")
        p.add_imm(X0, X23, 5120); p.ldr(X1, STATE, ST_PTR_HOST); p.mov_imm(X2, 512);  p.bl("memcpy")
        p.add_imm(X0, X23, 5632); p.ldr(X1, STATE, ST_PTR_PATH); p.mov_imm(X2, 1024); p.bl("memcpy")
        p.add_imm(X0, X23, 6656)
        p.ldr(X1, STATE, ST_PTR_TLS); p.mov_imm(X9, TLS_CERT_ISSUER); p.add(X1, X1, X9)
        p.mov_imm(X2, 208); p.bl("memcpy")
        p.ldr(X0, STATE, ST_URL_SCHEME); p.str(X0, SP, 0)
        p.ldr(X0, STATE, ST_URL_PORT);   p.str(X0, SP, 8)

        # Parse image URL -> DNS -> TCP -> optional TLS 1.3!
        p.mov(X0, X19); p.bl("parse_url")
        p.cmp_imm(X0, 0); p.blt(".restore_err")
        p.ldr(X0, STATE, ST_URL_SCHEME)
        p.cmp_imm(X0, 2); p.bhs(".restore_err")

        p.ldr(X0, STATE, ST_PTR_HOST); p.bl("dns_resolve")
        p.cbz(X0, ".restore_err")
        p.ldr(X1, STATE, ST_URL_PORT); p.bl("tcp_connect")
        p.cmp_imm(X0, 0); p.blt(".restore_err")
        p.str(X0, STATE, ST_NET_FD)
        p.str(XZR, STATE, ST_NET_IS_TLS)

        p.ldr(X1, STATE, ST_URL_SCHEME)
        p.cmp_imm(X1, 1); p.bne(".build_get")
        p.ldr(X0, STATE, ST_NET_FD); p.ldr(X1, STATE, ST_PTR_HOST); p.bl("tls_handshake")
        p.cmp_imm(X0, 0); p.blt(".close_err")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_NET_IS_TLS)

        # Build HTTP/1.1 GET into IMG_TMP_IDAT (temp req buffer)
        p.label(".build_get")
        p.mov_imm(X9, IMG_TMP_IDAT); p.add(X24, X22, X9)
        p.mov(X0, X24); p.adr(X1, s_http_get); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_PATH); p.bl("strcpy_end")
        p.adr(X1, s_http_h11); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_HOST); p.bl("strcpy_end")
        p.adr(X1, s_http_imgtail); p.bl("strcpy_end")
        p.sub(X1, X0, X24)
        p.mov(X0, X24); p.bl("net_send_all")
        p.cmp_imm(X0, 0); p.blt(".close_err")

        # Receive full raw HTTP response into IMG_TMP_RAW (up to 480 KB)
        p.mov_imm(X9, IMG_TMP_RAW); p.add(X25, X22, X9)
        p.mov_imm(X26, 0)              # total received
        p.mov_imm(X27, 0x78000)        # 480 KB max image response
        p.label(".rloop")
        p.sub(X1, X27, X26); p.cbz(X1, ".rdone")
        p.mov_imm(X2, 16384); p.cmp(X1, X2); p.csel(X1, X1, X2, "lo")
        p.add(X0, X25, X26); p.bl("net_recv_some")
        p.cmp_imm(X0, 0); p.ble(".rdone")
        p.add(X26, X26, X0)
        p.b(".rloop")

        p.label(".rdone")
        # Close TLS & TCP
        p.ldr(X0, STATE, ST_NET_IS_TLS); p.cbz(X0, ".cl_fd")
        p.bl("tls_close"); p.str(XZR, STATE, ST_NET_IS_TLS)
        p.label(".cl_fd")
        p.ldr(X0, STATE, ST_NET_FD); p.syscall(SYS_close)

        # Find \r\n\r\n
        p.mov(X0, X25); p.mov(X1, X26); p.bl("find_crlfcrlf")
        p.cmp_imm(X0, 0); p.blt(".restore_err")
        p.mov(X27, X0)                 # body_start offset

        # Check HTTP 200 status (simple check for " 200" in first 16 bytes)
        p.mov(X9, X25)
        p.label(".st_sp")
        p.ldrb_post(W0, X9, 1); p.cbz(W0, ".restore_err")
        p.cmp_imm(W0, ord(" ")); p.bne(".st_sp")
        p.mov(X0, X9); p.mov_imm(X1, 3); p.bl("atoi_u64")
        p.cmp_imm(X0, 200); p.bne(".restore_err")

        # Check if headers contain "chunked" (case-insensitive scan of [X25 .. X25+X27))
        p.mov(X9, X25); p.add(X10, X25, X27); p.mov_imm(X24, 0)
        p.label(".ck_scan")
        p.add_imm(X1, X9, 7); p.cmp(X1, X10); p.bhi(".copy_body")
        p.mov(X0, X9); p.adr(X1, s_te_chunk); p.mov_imm(X2, 7)
        p.str(X9, SP, 16); p.str(X10, SP, 24); p.bl("memcasecmp")
        p.ldr(X9, SP, 16); p.ldr(X10, SP, 24)
        p.cbnz(X0, ".ck_adv")
        p.mov_imm(X24, 1); p.b(".copy_body")
        p.label(".ck_adv")
        p.add_imm(X9, X9, 1); p.b(".ck_scan")

        p.label(".copy_body")
        p.add(X0, X25, X27)            # raw body ptr
        p.sub(X1, X26, X27)            # raw body len
        p.cbz(X24, ".plain_cpy")
        p.mov(X2, X20); p.mov(X3, X21); p.bl("dechunk_body")
        p.mov(X26, X0); p.b(".restore_ok")

        p.label(".plain_cpy")
        p.cmp(X1, X21); p.csel(X26, X21, X1, "hi")
        p.mov(X1, X0); p.mov(X0, X20); p.mov(X2, X26); p.bl("memcpy")
        p.b(".restore_ok")

        p.label(".close_err")
        p.ldr(X0, STATE, ST_NET_FD); p.syscall(SYS_close)
        p.label(".restore_err")
        p.mov_imm(X26, 0)

        p.label(".restore_ok")
        p.ldr(X0, STATE, ST_PTR_SCRATCH); p.mov(X1, X23); p.mov_imm(X2, 4096); p.bl("memcpy")
        p.ldr(X0, STATE, ST_PTR_URL);  p.add_imm(X1, X23, 4096); p.mov_imm(X2, 1024); p.bl("memcpy")
        p.ldr(X0, STATE, ST_PTR_HOST); p.add_imm(X1, X23, 5120); p.mov_imm(X2, 512);  p.bl("memcpy")
        p.ldr(X0, STATE, ST_PTR_PATH); p.add_imm(X1, X23, 5632); p.mov_imm(X2, 1024); p.bl("memcpy")
        p.ldr(X0, STATE, ST_PTR_TLS); p.mov_imm(X9, TLS_CERT_ISSUER); p.add(X0, X0, X9)
        p.add_imm(X1, X23, 6656); p.mov_imm(X2, 208); p.bl("memcpy")
        p.ldr(X0, SP, 0); p.str(X0, STATE, ST_URL_SCHEME)
        p.ldr(X0, SP, 8); p.str(X0, STATE, ST_URL_PORT)
        p.mov(X0, X26)
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)

    # ==================================================================
    # _load_local_file(path=X0, dst_buf=X1, dst_cap=X2) -> X0: bytes read (0 on err)
    # Shared by img_decode_src and css_fetch_external for file:// & relative local paths!
    # ==================================================================
    with p.func("_load_local_file"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)
        # Strip file:// if present
        p.mov(X0, X19); p.adr(X1, s_file_pfx); p.mov_imm(X2, 7); p.bl("strncasecmp")
        p.cbnz(X0, ".chk_rel")
        p.add_imm(X19, X19, 7); p.b(".open")
        p.label(".chk_rel")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord("/")); p.beq(".open")
        # Resolve relative to directory of ST_PTR_PATH into IMG_TMP_FILE + 0x7E000
        p.ldr(X22, STATE, ST_PTR_IMG_POOL); p.mov_imm(X9, IMG_TMP_FILE + 0x7E000); p.add(X22, X22, X9)
        p.ldr(X1, STATE, ST_PTR_PATH); p.mov(X2, X1); p.mov(X3, X1)
        p.label(".sl")
        p.ldrb(W4, X3, 0); p.cbz(W4, ".sl_c")
        p.cmp_imm(W4, ord("/")); p.bne(".sl_n"); p.mov(X2, X3)
        p.label(".sl_n")
        p.add_imm(X3, X3, 1); p.b(".sl")
        p.label(".sl_c")
        p.sub(X3, X2, X1); p.add_imm(X3, X3, 1)
        p.mov(X0, X22); p.mov(X2, X3)
        p.sub_imm(SP, SP, 16); p.str(X3, SP, 0); p.bl("memcpy")
        p.ldr(X3, SP, 0); p.add_imm(SP, SP, 16)
        p.add(X0, X22, X3); p.mov(X1, X19); p.bl("strcpy_end")
        p.mov(X19, X22)
        p.label(".open")
        p.mov_imm(X0, -2 if p.target == "darwin" else AT_FDCWD)
        p.mov(X1, X19); p.mov_imm(X2, O_RDONLY); p.mov_imm(X3, 0)
        p.syscall(SYS_openat); p.cmp_imm(X0, 0); p.blt(".err")
        p.mov(X19, X0); p.mov_imm(X22, 0)
        p.label(".rlp")
        p.sub(X2, X21, X22); p.cbz(X2, ".rdn")
        p.mov(X0, X19); p.add(X1, X20, X22); p.syscall(SYS_read)
        p.cmp_imm(X0, 0); p.ble(".rdn")
        p.add(X22, X22, X0); p.b(".rlp")
        p.label(".rdn")
        p.mov(X0, X19); p.syscall(SYS_close)
        p.mov(X0, X22); p.b(".done")
        p.label(".err")
        p.mov_imm(X0, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # img_decode_src(src_ptr=X0, src_len=X1) -> X0: ptr to 32bpp pixels (0 if none), X1: w, X2: h
    # Loads & decodes PNG or BMP from `data:image/...;base64,...`, `file://`, AND live `http://`/`https://`!
    # ==================================================================
    with p.func("img_decode_src"):
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X19, X0)                 # src ptr
        p.mov(X23, X1)                 # src len
        p.cbz(X23, ".err")
        p.ldr(X20, STATE, ST_PTR_IMG_POOL)
        p.mov_imm(X9, IMG_TMP_FILE); p.add(X21, X20, X9)  # X21 = temp file buf (512 KB)

        # 1. Check `data:...;base64,`
        p.cmp_imm(X23, 16); p.blo(".try_url")
        p.mov(X0, X19); p.adr(X1, s_data_pfx); p.mov_imm(X2, 5); p.bl("memcasecmp")
        p.cbnz(X0, ".try_url")
        # Scan for ";base64,"
        p.mov(X22, X19)
        p.add(X9, X19, X23)
        p.label(".find_b64")
        p.add_imm(X10, X22, 8); p.cmp(X10, X9); p.bhi(".err")
        p.mov(X0, X22); p.adr(X1, s_b64_marker); p.mov_imm(X2, 8)
        p.sub_imm(SP, SP, 16); p.str(X9, SP, 0)
        p.bl("memcasecmp")
        p.ldr(X9, SP, 0); p.add_imm(SP, SP, 16)
        p.cbz(X0, ".got_b64")
        p.add_imm(X22, X22, 1); p.b(".find_b64")
        p.label(".got_b64")
        p.add_imm(X22, X22, 8)
        p.sub(X1, X9, X22)
        p.mov(X0, X22); p.mov(X2, X21); p.mov_imm(X3, 0x7D000)
        p.bl("base64_decode")
        p.mov(X22, X0)
        p.b(".detect_fmt")

        # 2. Copy URL/path (decoding `&amp;` -> `&`, up to 500 bytes) into IMG_TMP_FILE + 0x7E800
        p.label(".try_url")
        p.mov_imm(X9, 0x7E800); p.add(X22, X21, X9)
        p.mov(X2, X19); p.add(X3, X19, X23)
        p.mov(X4, X22); p.mov_imm(X5, 0)
        p.label(".unesc_l")
        p.cmp(X2, X3); p.bhs(".unesc_done")
        p.cmp_imm(X5, 500); p.bhs(".unesc_done")
        p.ldrb(W0, X2, 0)
        p.cmp_imm(W0, ord("&")); p.bne(".unesc_put")
        # Check "&amp;"
        p.add_imm(X6, X2, 5); p.cmp(X6, X3); p.bhi(".unesc_put")
        p.ldrb(W6, X2, 1); p.cmp_imm(W6, ord("a")); p.bne(".unesc_put")
        p.ldrb(W6, X2, 2); p.cmp_imm(W6, ord("m")); p.bne(".unesc_put")
        p.ldrb(W6, X2, 3); p.cmp_imm(W6, ord("p")); p.bne(".unesc_put")
        p.ldrb(W6, X2, 4); p.cmp_imm(W6, ord(";")); p.bne(".unesc_put")
        p.add_imm(X2, X2, 4)
        p.label(".unesc_put")
        p.strb_post(W0, X4, 1); p.add_imm(X2, X2, 1); p.add_imm(X5, X5, 1)
        p.b(".unesc_l")
        p.label(".unesc_done")
        p.strb(WZR, X4, 0)
        p.mov(X19, X22)

        # Check `http://` or `https://` directly (works even from file:// or about:home!)
        p.mov(X0, X19); p.adr(X1, s_http_pfx); p.mov_imm(X2, 7); p.bl("strncasecmp")
        p.cbz(X0, ".try_remote_img")
        p.mov(X0, X19); p.adr(X1, s_https_pfx); p.mov_imm(X2, 8); p.bl("strncasecmp")
        p.cbz(X0, ".try_remote_img")

        # Check `file://` or relative local path when page scheme == file
        p.mov(X0, X19); p.adr(X1, s_file_pfx); p.mov_imm(X2, 7); p.bl("strncasecmp")
        p.cbz(X0, ".open_local")
        p.ldr(X0, STATE, ST_URL_SCHEME); p.cmp_imm(X0, 2); p.beq(".open_local")

        # 3. Live remote http:// or https:// JPEG/PNG/BMP image fetch (capped at 8/page for speed!)
        p.label(".try_remote_img")
        p.ldr(X0, STATE, ST_IMG_FETCH_CNT)
        p.cmp_imm(X0, 8); p.bhs(".err")
        p.ldr(X0, STATE, ST_IMG_POOL_POS)
        p.mov_imm(X1, 0x180000); p.cmp(X0, X1); p.bhs(".err")
        # Fetch URLs whose path contains .png, .bmp, .jpg, or .jpeg (skip .svg/.gif/trackers)
        p.mov(X22, X19)
        p.label(".ext_scan")
        p.ldrb(W0, X22, 0); p.cbz(W0, ".err")
        p.cmp_imm(W0, ord("?")); p.beq(".err")
        p.cmp_imm(W0, ord(".")); p.bne(".ext_adv")
        for ext_lbl, ext_n in ((s_png_ext, 4), (s_bmp_ext, 4), (s_jpg_ext, 4), (s_jpeg_ext, 5)):
            p.mov(X0, X22); p.adr(X1, ext_lbl); p.mov_imm(X2, ext_n); p.bl("memcasecmp")
            p.cbz(X0, ".ext_ok")
        p.label(".ext_adv")
        p.add_imm(X22, X22, 1); p.b(".ext_scan")

        p.label(".ext_ok")
        p.ldr(X0, STATE, ST_IMG_FETCH_CNT); p.add_imm(X0, X0, 1); p.str(X0, STATE, ST_IMG_FETCH_CNT)
        # Resolve relative/protocol-relative URL against current page into IMG_TMP_FILE + 0x7E000
        p.mov_imm(X9, 0x7E000); p.add(X1, X21, X9)
        p.mov(X0, X19); p.bl("resolve_url")
        p.mov(X1, X21); p.mov_imm(X2, 0x7D000)
        p.bl("_img_fetch_remote")
        p.mov(X22, X0)
        p.cbz(X22, ".err")
        p.b(".detect_fmt")

        p.label(".open_local")
        p.mov(X0, X19); p.mov(X1, X21); p.mov_imm(X2, 0x7D000); p.bl("_load_local_file")
        p.mov(X22, X0)

        # Auto-detect PNG, JPEG (0xFF 0xD8), or BMP magic bytes
        p.label(".detect_fmt")
        p.cmp_imm(X22, 16); p.blo(".err")
        p.ldrb(W0, X21, 0)
        p.cmp_imm(W0, 0x89); p.bne(".try_jpg")
        p.mov(X0, X21); p.mov(X1, X22); p.bl("decode_png")
        p.b(".done")
        p.label(".try_jpg")
        p.cmp_imm(W0, 0xFF); p.bne(".try_bmp")
        p.mov(X0, X21); p.mov(X1, X22); p.bl("decode_jpeg")
        p.b(".done")
        p.label(".try_bmp")
        p.cmp_imm(W0, ord("B")); p.bne(".err")
        p.mov(X0, X21); p.mov(X1, X22); p.bl("decode_bmp")
        p.b(".done")

        p.label(".err")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov_imm(X2, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23])
