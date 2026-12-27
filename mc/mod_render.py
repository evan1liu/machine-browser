"""Stage 4+5: Pure AArch64 machine-code TrueType Vector Font Engine, 32bpp rasterizer, chrome UI & PPM dumper.

Zero graphics or font libraries (no FreeType/HarfBuzz/CoreText/Cairo/Skia/SDL/PNG):
- Pure AArch64 TrueType quadratic-Bezier vector outline font engine (DEFLATE-packed planar curves,
  4x4 supersampled non-zero winding scanline rasterizer, 2D subpixel vector bold, 14-deg vector italic,
  256-slot direct-mapped arena glyph cache)
- Native 2x Apple Silicon Retina HiDPI framebuffer rendering on macOS (`R_SHIFT=1`), 0 extra bytes on Linux
- Anti-aliased rounded rectangles (`border-radius` px and %) and partial/rounded borders
- Box-filtered scaled image blitter with true per-pixel alpha compositing & rounded corners
- Dark-mode browser chrome + bottom telemetry bar + headless `--dump-ppm <path>` P6 dumper.
"""

from __future__ import annotations
import struct
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .font8x16 import build_vector_font
from .syscalls import SYS_openat, SYS_close, AT_FDCWD, O_WRONLY, O_CREAT, O_TRUNC
from .state import (
    ST_WIN_W, ST_WIN_H, ST_BIN_SIZE, ST_LOAD_MS, ST_RENDER_MS,
    ST_HTTP_STATUS, ST_HTTP_GZIP, ST_IS_HTTPS, ST_URL_SCHEME, ST_DOC_HEIGHT, ST_SCROLL_Y,
    ST_DRAW_CNT, ST_LINK_CNT, ST_TITLE_LEN, ST_PAGE_BG,
    ST_HOVER_LINK, ST_URL_EDITING, ST_URL_EDIT_LEN,
    ST_FIND_MODE, ST_FIND_LEN, ST_FIND_MATCHES, ST_FIND_CUR, FIND_Q_OFF,
    ST_INP_CNT, ST_INP_FOCUS, FORM_INP_OFF,
    INP_OFF_X, INP_OFF_Y, INP_OFF_W, INP_OFF_H, INP_OFF_VLEN, INP_OFF_SUBMIT, INP_OFF_VAL,
    ST_PTR_URL, ST_PTR_URL_INPUT, ST_PTR_TITLE, ST_PTR_STATUS,
    ST_PTR_SCRATCH, ST_PTR_TLS, ST_PTR_DRAW_CMDS, ST_PTR_LINKS, ST_PTR_FB,
    ST_PTR_FONT_VEC, ST_PTR_GLYPH_CACHE, ST_PTR_VEC_SCRATCH, ST_FONT_READY,
    FV_GLYPHS_OFF, FV_PT_X_OFF, FV_PT_Y_OFF, FV_PT_ON_OFF, FV_CLENS_OFF,
    VS_EDGES_OFF, VS_HITS_OFF, VS_EXP_OFF, VS_RING_OFF,
    CHROME_TOP_H, CHROME_BOT_H,
)
from .mod_tls import TLS_CIPHER, TLS_CERT_SAN, TLS_CERT_SUBJ
from .mod_css import LEN_PCT_TAG
from .mod_html import (
    CMD_TEXT, CMD_FILL_RECT, CMD_BORDER_RECT, CMD_HR_LINE, CMD_IMAGE,
    CMD_OFF_TYPE, CMD_OFF_FLAGS, CMD_OFF_X, CMD_OFF_Y, CMD_OFF_W, CMD_OFF_H,
    CMD_OFF_FG, CMD_OFF_BG, CMD_OFF_PTR, CMD_OFF_LEN, CMD_OFF_CHARW,
    CMD_OFF_LINKIDX, CMD_OFF_EXTRA,
    FLG_BOLD, FLG_ITALIC, FLG_UNDERLINE, FLG_LINK, FLG_CODE, FLG_PRE, COLOR_NONE,
    LINK_OFF_HREF,
)

# Dark-mode browser chrome palette
COL_CHROME_BG   = 0x000B1120
COL_CHROME_LINE = 0x001E293B
COL_BTN_BG      = 0x001E293B
COL_BTN_BD      = 0x00334155
COL_BTN_FG      = 0x00E2E8F0
COL_URL_BG      = 0x000F172A
COL_URL_BD      = 0x00334155
COL_URL_FOCUS   = 0x0038BDF8
COL_GO_BG       = 0x000284C7
COL_GO_FG       = 0x00FFFFFF
COL_TLS_BG      = 0x00064E3B
COL_TLS_FG      = 0x0034D399
COL_HTTP_BG     = 0x0078350F
COL_HTTP_FG     = 0x00FBBF24
COL_FILE_BG     = 0x001E3A8A
COL_FILE_FG     = 0x0093C5FD
COL_STATUS_FG   = 0x0094A3B8
COL_ACCENT      = 0x0038BDF8
COL_HOVER_LK    = 0x007DD3FC
COL_SCROLL_TRK  = 0x001E293B
COL_SCROLL_THB  = 0x00475569


def emit_render(p: Program, bin_size_val: int = 0) -> None:
    """Emit Pure AArch64 TrueType Vector Font Engine, smooth 32bpp rasterizer, chrome, and PPM dumper."""

    R_SHIFT = 1 if p.target == "darwin" else 0
    GCACHE_SLOT_SHIFT = 15 if R_SHIFT else 13  # 32 KB/slot (2x Retina) or 8 KB/slot (1x Linux)
    MAX_GLYPH_H = 170 if R_SHIFT else 84
    MAX_GLYPH_W = 190 if R_SHIFT else 94

    def sh_r(reg) -> None:
        if R_SHIFT:
            p.lsl_imm(reg, reg, R_SHIFT)

    vec_raw, vec_z, _ = build_vector_font()
    font_z_lbl = p.rodata(vec_z, align=4, name="font_vec_deflate", dedup=False)
    lbl_bez_w  = p.rodata(bytes([9, 6, 1, 4, 8, 4, 1, 6, 9, 0, 0, 16]), align=4, name="vec_bez_w", dedup=False)

    # Compact 5-button toolbar table: [s16 x_or_neg_from_right, u16 w, u32 bg, u32 bd, u32 fg, char[4] lbl+len]
    btn_defs = [
        (10,   34, COL_BTN_BG, COL_BTN_BD, COL_BTN_FG, b"<"),
        (50,   34, COL_BTN_BG, COL_BTN_BD, COL_BTN_FG, b">"),
        (90,   34, COL_BTN_BG, COL_BTN_BD, COL_BTN_FG, b"R"),
        (-104, 44, COL_GO_BG,  COL_ACCENT, COL_GO_FG,  b"GO"),
        (-54,  44, COL_BTN_BG, COL_BTN_BD, COL_BTN_FG, b"~"),
    ]
    btn_tbl = bytearray()
    for bx, bw, bg, bd, fg, lb in btn_defs:
        btn_tbl += struct.pack("<hHIIIB3s", bx, bw, bg, bd, fg, len(lb), lb.ljust(3, b"\x00"))
    lbl_btn_tbl = p.rodata(bytes(btn_tbl), align=4, name="chrome_btns", dedup=False)

    # 3-entry URL scheme badge table: [u32 bg, u32 fg, u8 x_txt, u8 len, char[6] txt] (16 B each!)
    bdg_tbl = (
        struct.pack("<IIBB6s", COL_HTTP_BG, COL_HTTP_FG, 146, 4, b"HTTP")
        + struct.pack("<IIBB6s", COL_TLS_BG,  COL_TLS_FG,  150, 3, b"TLS")
        + struct.pack("<IIBB6s", COL_FILE_BG, COL_FILE_FG, 146, 4, b"FILE")
    )
    lbl_bdg_tbl = p.rodata(bdg_tbl, align=4, name="chrome_bdgs", dedup=False)

    s_cursor   = p.cstr("_")
    s_sb_pfx   = p.cstr("AArch64 Raw MC | ")
    s_sb_bytes = p.cstr(" B | ")
    s_sb_ms    = p.cstr("ms | ")
    s_sb_ren   = p.cstr("ms ren")
    s_sb_http  = p.cstr("HTTP ")
    s_sb_tls   = p.cstr("TLS1.3[")
    s_sb_tls_a = p.cstr("TLS1.3/AES[")
    s_sb_tls_e = p.cstr("] | ")
    s_sb_gzip  = p.cstr("GZIP | ")
    s_sb_sep   = p.cstr(" - ")
    s_find_p   = p.cstr("Find: ")
    s_find_q1  = p.cstr('Find "')
    s_find_q2  = p.cstr('": ')
    s_find_sl  = p.cstr("/")
    s_find_m   = p.cstr(" hits (n=next, Esc)")
    s_find_z   = p.cstr("0 hits (Esc)")
    s_ppm_p6   = p.cstr("P6\n")
    s_ppm_sp   = p.cstr(" ")
    s_ppm_max  = p.cstr("\n255\n")

    # ==================================================================
    # _isqrt(n=X0) -> X0: floor(sqrt(n))
    # ==================================================================
    with p.func("_isqrt"):
        p.cmp_imm(X0, 0); p.ble(".zero")
        p.mov_imm(X1, 0); p.mov_imm(X2, 1 << 20)
        p.label(".sh")
        p.cmp(X2, X0); p.bls(".lp"); p.lsr_imm(X2, X2, 2); p.b(".sh")
        p.label(".lp")
        p.cbz(X2, ".ret"); p.add(X3, X1, X2); p.cmp(X0, X3); p.blo(".el")
        p.sub(X0, X0, X3); p.lsr_imm(X1, X1, 1); p.add(X1, X1, X2); p.b(".nx")
        p.label(".el")
        p.lsr_imm(X1, X1, 1)
        p.label(".nx")
        p.lsr_imm(X2, X2, 2); p.b(".lp")
        p.label(".ret")
        p.mov(X0, X1); p.ret()
        p.label(".zero")
        p.mov_imm(X0, 0); p.ret()

    # ==================================================================
    # _resolve_radius(rad_raw=X0, w=X1, h=X2) -> X0: clamped physical pixel radius
    # ==================================================================
    with p.func("_resolve_radius"):
        p.cbz(X0, ".ret")
        p.cmp(X1, X2); p.csel(X3, X1, X2, "lt")
        p.cmp_imm(X3, 2); p.blt(".z")
        p.tst_imm(X0, LEN_PCT_TAG); p.beq(".px_r")
        p.and_imm(X0, X0, 0x7FFF); p.mul(X0, X0, X3); p.mov_imm(X4, 100); p.udiv(X0, X0, X4); p.b(".cl")
        p.label(".px_r")
        sh_r(X0)
        p.label(".cl")
        p.lsr_imm(X3, X3, 1); p.cmp(X0, X3); p.csel(X0, X3, X0, "gt")
        p.label(".ret")
        p.ret()
        p.label(".z")
        p.mov_imm(X0, 0); p.ret()

    # ==================================================================
    # _rrect_row_inset(dy=X0, h=X1, r=X2) -> X0: horizontal pixel inset (0 if straight band)
    # ==================================================================
    with p.func("_rrect_row_inset"):
        p.prologue([X19, X20])
        p.cbz(X2, ".z")
        p.mov(X19, X2)
        p.cmp(X0, X2); p.bge(".cb")
        p.sub(X20, X2, X0); p.sub_imm(X20, X20, 1); p.b(".calc")
        p.label(".cb")
        p.sub(X3, X1, X2); p.cmp(X0, X3); p.blt(".z")
        p.sub(X20, X0, X3)
        p.label(".calc")
        p.mul(X0, X19, X19); p.mul(X1, X20, X20); p.subs(X0, X0, X1); p.csel(X0, XZR, X0, "lt")
        p.bl("_isqrt"); p.sub(X0, X19, X0); p.b(".dn")
        p.label(".z")
        p.mov_imm(X0, 0)
        p.label(".dn")
        p.epilogue([X19, X20])

    # ==================================================================
    # _alpha_blend(fg=W0, bg=W1, alpha=W2) -> W0: blended 0x00RRGGBB
    # ==================================================================
    with p.func("_alpha_blend"):
        p.mov_imm(W3, 255); p.sub(W3, W3, W2)
        p.ubfx(W4, W0, 16, 8); p.ubfx(W5, W1, 16, 8)
        p.mul(W4, W4, W2); p.madd(W4, W5, W3, W4); p.lsr_imm(W4, W4, 8)
        p.ubfx(W5, W0, 8, 8);  p.ubfx(W6, W1, 8, 8)
        p.mul(W5, W5, W2); p.madd(W5, W6, W3, W5); p.lsr_imm(W5, W5, 8)
        p.and_imm(W6, W0, 0xFF); p.and_imm(W7, W1, 0xFF)
        p.mul(W6, W6, W2); p.madd(W6, W7, W3, W6); p.lsr_imm(W6, W6, 8)
        p.lsl_imm(W0, W4, 16); p.orr(W0, W0, W5, "lsl", 8); p.orr(W0, W0, W6)
        p.ret()

    # ==================================================================
    # find_substr_ci(hay=X0, hlen=X1, needle=X2, nlen=X3) -> X0: offset or -1
    # ==================================================================
    with p.func("find_substr_ci"):
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.cbz(X22, ".nf"); p.cmp(X20, X22); p.blo(".nf")
        p.sub(X23, X20, X22); p.mov_imm(X20, 0)
        p.label(".loop")
        p.cmp(X20, X23); p.bhi(".nf")
        p.add(X0, X19, X20); p.mov(X1, X21); p.mov(X2, X22); p.bl("memcasecmp")
        p.cbz(X0, ".found"); p.add_imm(X20, X20, 1); p.b(".loop")
        p.label(".found")
        p.mov(X0, X20); p.b(".done")
        p.label(".nf")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23])

    # ==================================================================
    # _fb_fill_px(x=X0, y=X1, w=X2, h=X3, color=W4, cy0=X5, cy1=X6): physical pixels
    # fb_fill_rect_clip(...): logical CSS pixels (shifts by R_SHIFT then calls _fb_fill_px)
    # ==================================================================
    if R_SHIFT:
        with p.func("fb_fill_rect_clip"):
            for r in (X0, X1, X2, X3, X5, X6):
                p.lsl_imm(r, r, R_SHIFT)
            p.b("_fb_fill_px")

    with p.func("_fb_fill_px" if R_SHIFT else "fb_fill_rect_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.add(X9, X0, X2); p.add(X10, X1, X3)
        p.ldr(X11, STATE, ST_WIN_W); p.ldr(X12, STATE, ST_WIN_H)
        sh_r(X11); sh_r(X12)
        p.cmp_imm(X5, 0); p.csel(X5, XZR, X5, "lt")
        p.cmp(X6, X12);   p.csel(X6, X12, X6, "gt")
        p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt")
        p.cmp(X9, X11);   p.csel(X9, X11, X9, "gt")
        p.cmp(X0, X9);    p.bge(".done")
        p.cmp(X1, X5);    p.csel(X1, X5, X1, "lt")
        p.cmp(X10, X6);   p.csel(X10, X6, X10, "gt")
        p.cmp(X1, X10);   p.bge(".done")
        p.sub(X19, X9, X0); p.sub(X20, X10, X1); p.mov(W21, W4)
        p.lsl_imm(X22, X11, 2)
        p.mul(X23, X1, X11); p.add(X23, X23, X0); p.lsl_imm(X23, X23, 2)
        p.ldr(X24, STATE, ST_PTR_FB); p.add(X23, X24, X23)
        p.label(".rloop")
        p.cbz(X20, ".done")
        p.mov(X0, X23); p.mov(W1, W21); p.mov(X2, X19); p.bl("memset32")
        p.add(X23, X23, X22); p.sub_imm(X20, X20, 1); p.b(".rloop")
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    FILL_PX = "_fb_fill_px" if R_SHIFT else "fb_fill_rect_clip"

    with p.func("_fb_fill_chr"):
        p.mov_imm(X5, 0); p.ldr(X6, STATE, ST_WIN_H); p.b("fb_fill_rect_clip")

    with p.func("_fb_fill_vp"):
        p.mov_imm(X5, CHROME_TOP_H); p.ldr(X6, STATE, ST_WIN_H); p.sub_imm(X6, X6, CHROME_BOT_H)
        p.b("fb_fill_rect_clip")

    with p.func("_fb_txt_chr"):
        p.mov(W6, W5); p.mov_imm(X5, 8); p.mov_imm(X7, 0); p.b("fb_draw_text_clip")

    # ==================================================================
    # fb_fill_rrect_clip(x=X0, y=X1, w=X2, h=X3, color=W4, cy0=X5, cy1=X6, rad_raw=X7)
    # ==================================================================
    with p.func("fb_fill_rrect_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27])
        for r in (X0, X1, X2, X3, X5, X6):
            sh_r(r)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(W23, W4); p.mov(X24, X5); p.mov(X25, X6)
        p.mov(X0, X7); p.mov(X1, X21); p.mov(X2, X22); p.bl("_resolve_radius")
        p.mov(X26, X0)
        p.cbnz(X26, ".rounded")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X22)
        p.mov(W4, W23); p.mov(X5, X24); p.mov(X6, X25); p.bl(FILL_PX); p.b(".done")
        p.label(".rounded")
        p.mov_imm(X27, 0)
        p.label(".rlp")
        p.cmp(X27, X22); p.bge(".done")
        p.add(X9, X20, X27); p.cmp(X9, X24); p.blt(".rnxt"); p.cmp(X9, X25); p.bge(".done")
        p.mov(X0, X27); p.mov(X1, X22); p.mov(X2, X26); p.bl("_rrect_row_inset")
        p.sub(X2, X21, X0, "lsl", 1); p.cmp_imm(X2, 0); p.ble(".rnxt")
        p.add(X0, X19, X0); p.add(X1, X20, X27); p.mov_imm(X3, 1)
        p.mov(W4, W23); p.mov(X5, X24); p.mov(X6, X25); p.bl(FILL_PX)
        p.label(".rnxt")
        p.add_imm(X27, X27, 1); p.b(".rlp")
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27])

    # ==================================================================
    # fb_draw_border_clip(x=X0, y=X1, w=X2, h=X3, color=W4, thick=X5, cy0=X6, cy1=X7)
    # ==================================================================
    with p.func("fb_draw_border_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(W23, W4); p.mov(X24, X5); p.mov(X25, X6); p.mov(X26, X7)
        p.cbz(X24, ".done")
        for args in (
            (lambda: (p.mov(X0, X19), p.mov(X1, X20), p.mov(X2, X21), p.mov(X3, X24))),
            (lambda: (p.mov(X0, X19), p.add(X1, X20, X22), p.sub(X1, X1, X24), p.mov(X2, X21), p.mov(X3, X24))),
            (lambda: (p.mov(X0, X19), p.mov(X1, X20), p.mov(X2, X24), p.mov(X3, X22))),
            (lambda: (p.add(X0, X19, X21), p.sub(X0, X0, X24), p.mov(X1, X20), p.mov(X2, X24), p.mov(X3, X22))),
        ):
            args()
            p.mov(W4, W23); p.mov(X5, X25); p.mov(X6, X26); p.bl("fb_fill_rect_clip")
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26])

    # ==================================================================
    # fb_draw_rborder_clip(cmd_ptr=X0, screen_y=X1, cy0=X2, cy1=X3)
    # ==================================================================
    with p.func("fb_draw_rborder_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)
        p.ldrsw(X19, X0, CMD_OFF_X); p.mov(X20, X1)
        p.ldrsw(X21, X0, CMD_OFF_W); p.ldrsw(X22, X0, CMD_OFF_H)
        p.ldr(W23, X0, CMD_OFF_FG); p.mov(X24, X2); p.mov(X25, X3)
        p.ldr(W9, X0, CMD_OFF_EXTRA); p.and_imm(X26, X9, 0xFF); p.ubfx(X10, X9, 8, 4)
        p.ldr(W11, X0, CMD_OFF_FLAGS); p.cbz(X26, ".done")

        p.cmp_imm(X10, 1); p.beq(".s_top")
        p.cmp_imm(X10, 2); p.bne(".chk_rad")
        p.add(X1, X20, X22); p.sub(X1, X1, X26); p.b(".s_bar")
        p.label(".s_top")
        p.mov(X1, X20)
        p.label(".s_bar")
        p.mov(X0, X19); p.mov(X2, X21); p.mov(X3, X26)
        p.mov(W4, W23); p.mov(X5, X24); p.mov(X6, X25); p.bl("fb_fill_rect_clip"); p.b(".done")

        p.label(".chk_rad")
        for r in (X19, X20, X21, X22, X24, X25, X26):
            sh_r(r)
        p.mov(X0, X11); p.mov(X1, X21); p.mov(X2, X22); p.bl("_resolve_radius")
        p.mov(X27, X0); p.cbnz(X27, ".rounded")
        if R_SHIFT:
            p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X26); p.bl(".phys_r")
            p.mov(X0, X19); p.add(X1, X20, X22); p.sub(X1, X1, X26); p.mov(X2, X21); p.mov(X3, X26); p.bl(".phys_r")
            p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X26); p.mov(X3, X22); p.bl(".phys_r")
            p.add(X0, X19, X21); p.sub(X0, X0, X26); p.mov(X1, X20); p.mov(X2, X26); p.mov(X3, X22); p.bl(".phys_r")
        else:
            p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X22)
            p.mov(W4, W23); p.mov(X5, X26); p.mov(X6, X24); p.mov(X7, X25); p.bl("fb_draw_border_clip")
        p.b(".done")

        p.label(".rounded")
        p.str(XZR, SP, 0)
        p.label(".rlp")
        p.ldr(X9, SP, 0); p.cmp(X9, X22); p.bge(".done")
        p.add(X10, X20, X9); p.cmp(X10, X24); p.blt(".rnxt"); p.cmp(X10, X25); p.bge(".done")
        p.mov(X0, X9); p.mov(X1, X22); p.mov(X2, X27); p.bl("_rrect_row_inset")
        p.str(X0, SP, 8)
        p.ldr(X9, SP, 0)
        p.cmp(X9, X26); p.blt(".full_band")
        p.sub(X1, X22, X26); p.cmp(X9, X1); p.bge(".full_band")
        p.subs(X2, X27, X26); p.csel(X2, XZR, X2, "lt")
        p.sub(X0, X9, X26); p.sub(X1, X22, X26, "lsl", 1); p.bl("_rrect_row_inset")
        p.add(X0, X0, X26); p.ldr(X12, SP, 8)
        p.sub(X14, X0, X12); p.cmp(X14, X26); p.csel(X14, X26, X14, "lt")
        p.str(X14, SP, 16)
        p.ldr(X9, SP, 0); p.add(X0, X19, X12); p.mov(X2, X14); p.bl(".row_span")
        p.ldr(X9, SP, 0); p.ldp(X12, X14, SP, 8)
        p.add(X0, X19, X21); p.sub(X0, X0, X12); p.sub(X0, X0, X14); p.mov(X2, X14)
        p.bl(".row_span"); p.b(".rnxt")
        p.label(".full_band")
        p.ldp(X9, X12, SP, 0)
        p.add(X0, X19, X12); p.sub(X2, X21, X12, "lsl", 1); p.bl(".row_span")
        p.label(".rnxt")
        p.ldr(X9, SP, 0); p.add_imm(X9, X9, 1); p.str(X9, SP, 0); p.b(".rlp")
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)
        p.label(".row_span")
        p.add(X1, X20, X9); p.mov_imm(X3, 1)
        p.label(".phys_r")
        p.mov(W4, W23); p.mov(X5, X24); p.mov(X6, X25); p.b(FILL_PX)

    # ==================================================================
    # vec_font_init(): Inflates planar TrueType vector font once into BUF_FONT_VEC
    # and unpacks G[95] + absolute pt_x/pt_y/pt_on + c_lens for zero-overhead rasterization!
    # ==================================================================
    with p.func("vec_font_init"):
        p.ldr(X9, STATE, ST_FONT_READY); p.cbnz(X9, ".ret_fast")
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27])
        p.ldr(X19, STATE, ST_PTR_FONT_VEC)
        p.adr(X0, font_z_lbl); p.mov_imm(X1, len(vec_z))
        p.mov(X2, X19); p.mov_imm(X3, 8192); p.bl("deflate_inflate")

        p.ldrh(W20, X19, 0)            # X20 = total_cont (C)
        p.ldrh(W21, X19, 2)            # X21 = total_pts  (P)
        # Copy c_lens[C] -> BUF_FONT_VEC + FV_CLENS_OFF
        p.add_imm(X0, X19, FV_CLENS_OFF); p.add_imm(X1, X19, 194); p.mov(X2, X20); p.bl("memcpy")

        # Unpack on_bits[(P+7)//8] -> pt_on[P] at FV_PT_ON_OFF
        p.add_imm(X22, X19, 194); p.add(X22, X22, X20)            # dx_ptr
        p.add(X23, X22, X21)                                      # dy_ptr
        p.add(X24, X23, X21)                                      # on_bits_ptr
        p.add_imm(X25, X19, FV_PT_ON_OFF)
        p.mov_imm(X9, 0)
        p.label(".on_lp")
        p.cmp(X9, X21); p.bhs(".on_dn")
        p.lsr_imm(X10, X9, 3); p.ldrb_reg(W11, X24, X10)
        p.and_imm(X12, X9, 7); p.lsr(W11, W11, W12); p.and_imm(W11, W11, 1)
        p.strb_reg(W11, X25, X9); p.add_imm(X9, X9, 1); p.b(".on_lp")

        # Unpack G[95] + delta-decode dx/dy -> absolute pt_x[P], pt_y[P]
        p.label(".on_dn")
        p.add_imm(X24, X19, FV_PT_X_OFF)
        p.add_imm(X25, X19, FV_PT_Y_OFF)
        p.add_imm(X26, X19, FV_GLYPHS_OFF)
        p.add_imm(X27, X19, FV_CLENS_OFF)
        p.mov_imm(X9, 0)               # g = 0..94
        p.mov_imm(X10, 0)              # cur_c
        p.mov_imm(X11, 0)              # cur_p
        p.label(".g_lp")
        p.cmp_imm(X9, 95); p.bhs(".g_dn")
        p.add_imm(X1, X9, 4);  p.ldrb_reg(W12, X19, X1)           # adv_q
        p.add_imm(X1, X9, 99); p.ldrb_reg(W13, X19, X1)           # n_cont
        p.add(X14, X26, X9, "lsl", 3)
        p.strb(W12, X14, 0); p.strb(W13, X14, 1); p.strh(W10, X14, 2); p.str(W11, X14, 4)
        p.label(".c_lp")
        p.cbz(X13, ".g_nx")
        p.ldrb_reg(W14, X27, X10); p.add_imm(X10, X10, 1)         # clen
        p.mov_imm(W15, 0); p.mov_imm(W0, 0)                       # px, py
        p.label(".p_lp")
        p.cbz(X14, ".c_nx")
        p.ldrb_reg(W1, X22, X11); p.add(W15, W15, W1); p.strb_reg(W15, X24, X11)
        p.ldrb_reg(W2, X23, X11); p.add(W0, W0, W2);   p.strb_reg(W0, X25, X11)
        p.add_imm(X11, X11, 1); p.sub_imm(X14, X14, 1); p.b(".p_lp")
        p.label(".c_nx")
        p.sub_imm(X13, X13, 1); p.b(".c_lp")
        p.label(".g_nx")
        p.add_imm(X9, X9, 1); p.b(".g_lp")

        p.label(".g_dn")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_FONT_READY)
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27])
        p.label(".ret_fast")
        p.ret()

    # ==================================================================
    # _vec_add_edge(x0=X0, y0=X1, x1=X2, y1=X3, ctx=X4)
    # ctx: +0=S, +8=style, +16=edges_ptr, +24=edge_cnt, +32=max_sx
    # ==================================================================
    with p.func("_vec_add_edge"):
        p.ldr(X9, X4, 24); p.cmp_imm(X9, 512); p.bhs(".ret")
        p.ldr(X10, X4, 8); p.tst_imm(X10, FLG_ITALIC); p.beq(".no_it")
        p.mov_imm(X11, 128)
        p.sub(X12, X11, X1); p.add(X0, X0, X12, "asr", 2); p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt")
        p.sub(X12, X11, X3); p.add(X2, X2, X12, "asr", 2); p.cmp_imm(X2, 0); p.csel(X2, XZR, X2, "lt")
        p.label(".no_it")
        p.ldr(X10, X4, 0)              # S = px_h * 4
        p.mul(X0, X0, X10); p.lsl_imm(X0, X0, 1)
        p.mul(X1, X1, X10); p.lsl_imm(X1, X1, 1)
        p.mul(X2, X2, X10); p.lsl_imm(X2, X2, 1)
        p.mul(X3, X3, X10); p.lsl_imm(X3, X3, 1)
        p.ldr(X11, X4, 32)
        p.cmp(X0, X11); p.csel(X11, X0, X11, "gt")
        p.cmp(X2, X11); p.csel(X11, X2, X11, "gt")
        p.str(X11, X4, 32)
        p.cmp(X1, X3); p.beq(".ret")
        p.mov_imm(W12, 1); p.blt(".st")
        p.mov(X13, X0); p.mov(X0, X2); p.mov(X2, X13)
        p.mov(X13, X1); p.mov(X1, X3); p.mov(X3, X13)
        p.mov_imm(W12, -1)
        p.label(".st")
        p.ldr(X13, X4, 16); p.add(X13, X13, X9, "lsl", 5)
        p.str(W0, X13, 0); p.str(W1, X13, 4); p.str(W2, X13, 8); p.str(W3, X13, 12); p.str(W12, X13, 16)
        p.add_imm(X9, X9, 1); p.str(X9, X4, 24)
        p.label(".ret")
        p.ret()

    # ==================================================================
    # _vec_rasterize_glyph(ch_idx=X0, px_h=X1, style=W2, slot=X3)
    # Full 4x4 supersampled non-zero winding TrueType quadratic-Bezier rasterizer
    # with 2D subpixel vector bold (Minkowski sum) and 14-deg vector italic!
    # ==================================================================
    with p.func("_vec_rasterize_glyph"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=128)
        # Clamp px_h to [6, MAX_GLYPH_H]
        p.cmp_imm(X1, 6);           p.mov_imm(X9, 6);           p.csel(X1, X9, X1, "lo")
        p.cmp_imm(X1, MAX_GLYPH_H); p.mov_imm(X9, MAX_GLYPH_H); p.csel(X1, X9, X1, "hi")
        p.str(X3, SP, 40); p.str(X1, SP, 48)
        p.lsl_imm(X9, X1, 2); p.str(X9, SP, 0)                    # [SP+0] = S = px_h * 4
        p.str(X2, SP, 8)                                          # [SP+8] = style
        p.ldr(X19, STATE, ST_PTR_VEC_SCRATCH)
        p.str(X19, SP, 16); p.str(XZR, SP, 24); p.str(XZR, SP, 32)  # edges_ptr, edge_cnt=0, max_sx=0
        p.add_imm(X10, X19, VS_RING_OFF); p.str(X10, SP, 88)
        p.add_imm(X10, X19, VS_HITS_OFF); p.str(X10, SP, 96)

        # Compute 2D subpixel bold dilation (bx, by = bx*2//3)
        p.mov_imm(X10, 0); p.mov_imm(X11, 0)
        p.tst_imm(W2, FLG_BOLD); p.beq(".b_st")
        p.mov_imm(X12, 9); p.mul(X10, X9, X12); p.mov_imm(X12, 160); p.udiv(X10, X10, X12)
        p.cmp_imm(X10, 2);  p.mov_imm(X12, 2);  p.csel(X10, X12, X10, "lo")
        p.cmp_imm(X10, 28); p.mov_imm(X12, 28); p.csel(X10, X12, X10, "hi")
        p.lsl_imm(X11, X10, 1); p.mov_imm(X12, 3); p.udiv(X11, X11, X12)
        p.label(".b_st")
        p.stp(X10, X11, SP, 56)        # [SP+56]=bx, [SP+64]=by

        # Lookup glyph header G[ch_idx]
        p.ldr(X20, STATE, ST_PTR_FONT_VEC)
        p.add_imm(X9, X20, FV_GLYPHS_OFF); p.add(X9, X9, X0, "lsl", 3)
        p.ldrb(W21, X9, 1)             # X21 = n_cont
        p.cbnz(X21, ".has_cont")
        p.str(WZR, X3, 8); p.str(W1, X3, 12); p.b(".done")

        p.label(".has_cont")
        p.ldrh(W22, X9, 2)             # X22 = cur_c
        p.ldr(W23, X9, 4)              # X23 = cur_p
        p.add_imm(X24, X19, VS_EXP_OFF)  # X24 = exp_pts[256] (4 B each: x2, y2, on)

        # ---- 1. Decode all contours -> quadratic Bezier flattening -> edges ----
        p.label(".cont_lp")
        p.cbz(X21, ".sweep")
        p.add_imm(X9, X20, FV_CLENS_OFF); p.ldrb_reg(W25, X9, X22)  # X25 = clen
        p.add_imm(X22, X22, 1)
        p.mov_imm(X26, 0)              # X26 = m (expanded pt count)
        p.mov_imm(X27, 0)              # X27 = i (0..clen-1)
        p.label(".exp_lp")
        p.cmp(X27, X25); p.bhs(".exp_dn")
        p.add(X9, X23, X27)            # pi = cur_p + i
        p.add_imm(X10, X27, 1); p.cmp(X10, X25); p.csel(X10, XZR, X10, "hs"); p.add(X10, X23, X10)  # ni
        p.add_imm(X11, X20, FV_PT_X_OFF); p.ldrb_reg(W12, X11, X9); p.ldrb_reg(W13, X11, X10)
        p.add_imm(X11, X20, FV_PT_Y_OFF); p.ldrb_reg(W14, X11, X9); p.ldrb_reg(W15, X11, X10)
        p.add_imm(X11, X20, FV_PT_ON_OFF); p.ldrb_reg(W0, X11, X9); p.ldrb_reg(W1, X11, X10)
        p.cmp_imm(X26, 250); p.bhs(".exp_nx")
        p.add(X2, X24, X26, "lsl", 2)
        p.lsl_imm(W3, W12, 1); p.strb(W3, X2, 0)
        p.lsl_imm(W3, W14, 1); p.strb(W3, X2, 1)
        p.strb(W0, X2, 2); p.add_imm(X26, X26, 1)
        p.orr(W3, W0, W1); p.cbnz(W3, ".exp_nx")  # both off-curve -> insert implicit on-curve midpoint!
        p.add(X2, X24, X26, "lsl", 2)
        p.add(W3, W12, W13); p.strb(W3, X2, 0)
        p.add(W3, W14, W15); p.strb(W3, X2, 1)
        p.mov_imm(W3, 1); p.strb(W3, X2, 2); p.add_imm(X26, X26, 1)
        p.label(".exp_nx")
        p.add_imm(X27, X27, 1); p.b(".exp_lp")

        p.label(".exp_dn")
        p.add(X23, X23, X25)           # cur_p += clen
        p.cmp_imm(X26, 3); p.blo(".cont_nx")
        # Find first_on in X25
        p.mov_imm(X25, 0)
        p.label(".fon_lp")
        p.cmp(X25, X26); p.bhs(".fon_z")
        p.add(X9, X24, X25, "lsl", 2); p.ldrb(W0, X9, 2); p.cbnz(W0, ".fon_ok")
        p.add_imm(X25, X25, 1); p.b(".fon_lp")
        p.label(".fon_z")
        p.mov_imm(X25, 0)
        p.label(".fon_ok")
        p.mov_imm(X27, 0)              # k = 0..m-1

        p.label(".seg_lp")
        p.cmp(X27, X26); p.bhs(".cont_nx")
        p.add(X9, X25, X27); p.cmp(X9, X26); p.blo(".i0_ok"); p.sub(X9, X9, X26)
        p.label(".i0_ok")
        p.add_imm(X10, X9, 1); p.cmp(X10, X26); p.csel(X10, XZR, X10, "hs")
        p.add(X9, X24, X9, "lsl", 2); p.add(X11, X24, X10, "lsl", 2)
        p.ldrb(W0, X9, 0); p.ldrb(W1, X9, 1)
        p.ldrb(W2, X11, 0); p.ldrb(W3, X11, 1); p.ldrb(W12, X11, 2)
        p.cbz(W12, ".quad_seg")
        # Straight segment p0 -> p1
        p.mov(X4, SP); p.bl("_vec_add_edge")
        p.add_imm(X27, X27, 1); p.b(".seg_lp")

        p.label(".quad_seg")
        # Quadratic Bezier (p0, p1, p2) subdivided in 4 exact integer steps!
        p.add_imm(X10, X10, 1); p.cmp(X10, X26); p.csel(X10, XZR, X10, "hs")
        p.add(X11, X24, X10, "lsl", 2)
        p.ldrb(W5, X11, 0); p.ldrb(W6, X11, 1)  # p2x, p2y
        # Save p0, p1, p2, prev_x, prev_y at [SP+104..127] (temporarily reuse sweep slots!)
        p.strb(W0, SP, 104); p.strb(W1, SP, 105)  # p0x, p0y
        p.strb(W2, SP, 106); p.strb(W3, SP, 107)  # p1x, p1y
        p.strb(W5, SP, 108); p.strb(W6, SP, 109)  # p2x, p2y
        p.strb(W0, SP, 110); p.strb(W1, SP, 111)  # prev_x, prev_y
        p.mov_imm(X9, 0); p.str(X9, SP, 112)      # step = 0..3
        p.label(".bz_lp")
        p.ldr(X9, SP, 112); p.cmp_imm(X9, 4); p.bhs(".bz_dn")
        p.adr(X10, lbl_bez_w); p.add(X10, X10, X9); p.add(X10, X10, X9, "lsl", 1)
        p.ldrb(W11, X10, 0); p.ldrb(W12, X10, 1); p.ldrb(W13, X10, 2)
        p.ldrb(W0, SP, 104); p.ldrb(W1, SP, 106); p.ldrb(W2, SP, 108)
        p.mul(W2, W2, W13); p.madd(W2, W1, W12, W2); p.madd(W2, W0, W11, W2)
        p.add_imm(W2, W2, 8); p.lsr_imm(W2, W2, 4)
        p.ldrb(W0, SP, 105); p.ldrb(W1, SP, 107); p.ldrb(W3, SP, 109)
        p.mul(W3, W3, W13); p.madd(W3, W1, W12, W3); p.madd(W3, W0, W11, W3)
        p.add_imm(W3, W3, 8); p.lsr_imm(W3, W3, 4)
        p.ldrb(W0, SP, 110); p.ldrb(W1, SP, 111)
        p.strb(W2, SP, 110); p.strb(W3, SP, 111)
        p.mov(X4, SP); p.bl("_vec_add_edge")
        p.ldr(X9, SP, 112); p.add_imm(X9, X9, 1); p.str(X9, SP, 112); p.b(".bz_lp")
        p.label(".bz_dn")
        p.add_imm(X27, X27, 2); p.b(".seg_lp")

        p.label(".cont_nx")
        p.sub_imm(X21, X21, 1); p.b(".cont_lp")

        # ---- 2. 4x4 Supersampled Non-Zero Winding Scanline Sweep + 2D Subpixel Bold ----
        p.label(".sweep")
        p.ldr(X9, SP, 32); p.ldr(X10, SP, 56)                     # max_sx, bx
        p.lsr_imm(X9, X9, 8); p.add(X9, X9, X10); p.lsr_imm(X9, X9, 2); p.add_imm(X9, X9, 2)
        p.cmp_imm(X9, 1);           p.mov_imm(X10, 1);           p.csel(X9, X10, X9, "lo")
        p.cmp_imm(X9, MAX_GLYPH_W); p.mov_imm(X10, MAX_GLYPH_W); p.csel(X9, X10, X9, "hi")
        p.str(X9, SP, 72)              # w
        p.lsl_imm(X10, X9, 2); p.str(X10, SP, 80)                 # w_sub = w * 4
        p.ldr(X20, SP, 40); p.ldr(X21, SP, 48)                    # slot, px_h
        p.str(W9, X20, 8); p.str(W21, X20, 12)
        p.add_imm(X0, X20, 16); p.mov_imm(X1, 0); p.mul(X2, X9, X21); p.bl("memset")
        p.ldr(X0, SP, 88); p.mov_imm(X1, 0); p.ldr(X2, SP, 64); p.add_imm(X2, X2, 1)
        p.lsl_imm(X2, X2, 10); p.bl("memset")

        p.str(XZR, SP, 104)            # ring_idx = 0
        p.str(XZR, SP, 112)            # sy = 0
        p.ldr(X22, SP, 16)             # edges_ptr
        p.ldr(X23, SP, 24)             # edge_cnt
        p.ldr(X24, SP, 96)             # hits_ptr

        p.label(".sy_lp")
        p.ldr(X25, SP, 112); p.ldr(X9, SP, 0); p.cmp(X25, X9); p.bhs(".scale_alpha")
        p.lsl_imm(X26, X25, 8); p.add_imm(X26, X26, 128)          # yc = (sy<<8) + 128

        # Collect edge intersections
        p.mov_imm(X27, 0)              # hit_cnt = 0
        p.mov_imm(X9, 0)               # e = 0
        p.label(".e_lp")
        p.cmp(X9, X23); p.bhs(".sort_hits")
        p.add(X10, X22, X9, "lsl", 5)
        p.ldrsw(X11, X10, 4);  p.cmp(X26, X11); p.blt(".e_nx")    # yc < y0
        p.ldrsw(X12, X10, 12); p.cmp(X26, X12); p.bge(".e_nx")    # yc >= y1
        p.ldrsw(X13, X10, 0);  p.ldrsw(X14, X10, 8); p.ldr(W15, X10, 16)
        p.sub(X0, X26, X11); p.sub(X1, X14, X13); p.mul(X0, X0, X1)
        p.sub(X2, X12, X11); p.sdiv(X0, X0, X2); p.add(X0, X13, X0)
        p.cmp_imm(X27, 256); p.bhs(".e_nx")
        p.add(X1, X24, X27, "lsl", 3); p.str(W0, X1, 0); p.str(W15, X1, 4)
        p.add_imm(X27, X27, 1)
        p.label(".e_nx")
        p.add_imm(X9, X9, 1); p.b(".e_lp")

        # Insertion-sort hits[0..hit_cnt-1] by signed ix
        p.label(".sort_hits")
        p.mov_imm(X9, 1)
        p.label(".si_lp")
        p.cmp(X9, X27); p.bhs(".fill_ring")
        p.add(X10, X24, X9, "lsl", 3); p.ldrsw(X11, X10, 0); p.ldr(W12, X10, 4)
        p.sub_imm(X13, X9, 1)
        p.label(".sj_lp")
        p.cmp_imm(X13, 0); p.blt(".sj_dn")
        p.add(X14, X24, X13, "lsl", 3); p.ldrsw(X15, X14, 0)
        p.cmp(X15, X11); p.ble(".sj_dn")
        p.ldr(W0, X14, 4); p.str(W15, X14, 8); p.str(W0, X14, 12)
        p.sub_imm(X13, X13, 1); p.b(".sj_lp")
        p.label(".sj_dn")
        p.add_imm(X13, X13, 1); p.add(X14, X24, X13, "lsl", 3)
        p.str(W11, X14, 0); p.str(W12, X14, 4)
        p.add_imm(X9, X9, 1); p.b(".si_lp")

        # Zero current ring row & rasterize non-zero winding spans
        p.label(".fill_ring")
        p.ldr(X9, SP, 88); p.ldr(X10, SP, 104); p.add(X19, X9, X10, "lsl", 10)  # X19 = cur_row
        p.mov(X0, X19); p.mov_imm(X1, 0); p.ldr(X2, SP, 80); p.bl("memset")

        p.mov_imm(X9, 0)               # k = 0..hit_cnt-1
        p.mov_imm(X10, 0)              # wind = 0
        p.mov_imm(X11, 0)              # x_start
        p.ldr(X12, SP, 56)             # bx
        p.ldr(X13, SP, 80)             # w_sub
        p.mov_imm(W14, 1)
        p.label(".hw_lp")
        p.cmp(X9, X27); p.bhs(".accum_row")
        p.add(X15, X24, X9, "lsl", 3); p.ldrsw(X0, X15, 0); p.ldrsw(X1, X15, 4)
        p.mov(X2, X10); p.add(X10, X10, X1)
        p.cbnz(X2, ".hw_chk0")
        p.cbz(X10, ".hw_nx"); p.mov(X11, X0); p.b(".hw_nx")
        p.label(".hw_chk0")
        p.cbnz(X10, ".hw_nx")
        p.add_imm(X3, X11, 128); p.asr_imm(X3, X3, 8); p.cmp_imm(X3, 0); p.csel(X3, XZR, X3, "lt")
        p.add_imm(X4, X0, 128);  p.asr_imm(X4, X4, 8); p.add(X4, X4, X12)
        p.cmp(X4, X13); p.csel(X4, X13, X4, "gt")
        p.label(".sp_lp")
        p.cmp(X3, X4); p.bge(".hw_nx")
        p.strb_reg(W14, X19, X3); p.add_imm(X3, X3, 1); p.b(".sp_lp")
        p.label(".hw_nx")
        p.add_imm(X9, X9, 1); p.b(".hw_lp")

        # Accumulate sub-scanline (or OR of ring[0..by] for 2D bold!) into alpha_row[sy >> 2]
        p.label(".accum_row")
        p.ldr(X9, SP, 72)              # w
        p.lsr_imm(X10, X25, 2); p.mul(X10, X10, X9)
        p.add_imm(X11, X20, 16); p.add(X11, X11, X10)             # alpha_row
        p.ldr(X12, SP, 64)             # by (0 for regular -> 1-iter fast path!)
        p.ldr(X13, SP, 80)             # w_sub
        p.ldr(X15, SP, 88)             # ring_ptr
        p.mov_imm(X14, 0)
        p.label(".acb_sx")
        p.cmp(X14, X13); p.bhs(".sy_nx")
        p.mov_imm(X0, 0)
        p.label(".acb_r")
        p.add(X1, X15, X0, "lsl", 10); p.ldrb_reg(W2, X1, X14); p.cbnz(W2, ".acb_hit")
        p.add_imm(X0, X0, 1); p.cmp(X0, X12); p.bls(".acb_r"); p.b(".acb_n")
        p.label(".acb_hit")
        p.lsr_imm(X1, X14, 2); p.ldrb_reg(W2, X11, X1); p.add_imm(W2, W2, 1); p.strb_reg(W2, X11, X1)
        p.label(".acb_n")
        p.add_imm(X14, X14, 1); p.b(".acb_sx")

        p.label(".sy_nx")
        p.ldr(X9, SP, 104); p.add_imm(X9, X9, 1)
        p.ldr(X10, SP, 64); p.cmp(X9, X10); p.csel(X9, XZR, X9, "hi"); p.str(X9, SP, 104)
        p.add_imm(X25, X25, 1); p.str(X25, SP, 112); p.b(".sy_lp")

        # ---- 3. Convert 0..16 coverage -> 0..255 alpha (max 16*16-1 == 255!) ----
        p.label(".scale_alpha")
        p.ldr(X9, SP, 72); p.mul(X9, X9, X21)
        p.add_imm(X10, X20, 16); p.mov_imm(X11, 0)
        p.label(".sa_lp")
        p.cmp(X11, X9); p.bhs(".done")
        p.ldrb_reg(W0, X10, X11); p.cbz(W0, ".sa_nx")
        p.lsl_imm(W0, W0, 4); p.sub_imm(W0, W0, 1); p.strb_reg(W0, X10, X11)
        p.label(".sa_nx")
        p.add_imm(X11, X11, 1); p.b(".sa_lp")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=128)

    # ==================================================================
    # fb_draw_text_clip(x=X0, y=X1, ptr=X2, len=X3, color=W4, char_w=X5, flags=W6, clip_mode=X7)
    # Renders TrueType vector quadratic-Bezier glyphs with 256-slot cache & 2x Retina support!
    # ==================================================================
    with p.func("fb_draw_text_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=96)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(W23, W4); p.mov(X24, X5); p.mov(W25, W6); p.str(X7, SP, 40)
        p.cbnz(X7, ".mode_ok"); p.orr_imm(W25, W25, FLG_CODE)
        p.label(".mode_ok")

        p.bl("vec_font_init")

        # Draw underline in logical coords (_fb_fill_chr / _fb_fill_vp handle R_SHIFT!)
        p.tst_imm(W25, FLG_UNDERLINE); p.beq(".after_ul")
        p.mov(X0, X21); p.mov(X1, X22); p.mov(X2, X24); p.mov(W3, W25); p.bl("text_measure_px")
        p.mov(X2, X0); p.mov(X0, X19)
        p.add(X1, X20, X24, "lsl", 1); p.sub_imm(X1, X1, 2); p.mov_imm(X3, 1); p.mov(W4, W23)
        p.ldr(X7, SP, 40); p.cbz(X7, ".ul_chr"); p.bl("_fb_fill_vp"); p.b(".after_ul")
        p.label(".ul_chr")
        p.bl("_fb_fill_chr")

        p.label(".after_ul")
        sh_r(X19); sh_r(X20); sh_r(X24)  # physical (x, y, char_w)
        p.ldr(X9, STATE, ST_WIN_H); sh_r(X9)
        p.mov_imm(X10, 0); p.mov(X11, X9)
        p.ldr(X7, SP, 40); p.cbz(X7, ".clip_st")
        p.mov_imm(X10, CHROME_TOP_H << R_SHIFT); p.sub_imm(X11, X9, CHROME_BOT_H << R_SHIFT)
        p.label(".clip_st")
        p.stp(X10, X11, SP, 0)         # [SP+0]=cy0, [SP+8]=cy1
        p.ldr(X12, STATE, ST_WIN_W); sh_r(X12)
        p.lsl_imm(X26, X24, 1)         # X26 = line_h = char_w * 2 (physical)
        p.stp(X12, X26, SP, 16)        # [SP+16]=fb_w, [SP+24]=line_h
        p.ldr(X13, STATE, ST_PTR_FB); p.str(X13, SP, 32)

        # Reject vertically off-screen line
        p.add(X0, X20, X26); p.cmp(X0, X10); p.ble(".done")
        p.cmp(X20, X11); p.bge(".done")

        # Monospace (`FLG_CODE|FLG_PRE`): rasterize at 1.5*char_w centered in cell so 'm'/'w' never collide!
        p.mov(X0, X26); p.mov_imm(X1, 0)
        p.tst_imm(W25, FLG_CODE | FLG_PRE); p.beq(".sz_st")
        p.add(X0, X24, X24, "lsr", 1)  # px_h = char_w * 1.5
        p.lsr_imm(X1, X24, 2)          # y_off = char_w / 4
        p.label(".sz_st")
        p.stp(X0, X1, SP, 48)          # [SP+48]=px_h, [SP+56]=y_off

        p.label(".char_loop")
        p.cbz(X22, ".done")
        p.ldr(X12, SP, 16); p.cmp(X19, X12); p.bge(".done")
        p.ldrb_post(W0, X21, 1); p.sub_imm(X22, X22, 1)
        p.str(X0, SP, 64)              # saved ASCII char
        p.cmp_imm(W0, 33); p.blo(".next_ch")
        p.cmp_imm(W0, 126); p.bhi(".next_ch")

        p.sub_imm(X0, X0, 32)          # ch_idx (1..94)
        p.ldr(X1, SP, 48)              # px_h
        p.and_imm(W2, W25, FLG_BOLD | FLG_ITALIC)
        # Tag = ch_idx | (px_h<<8) | (style<<24) | (1<<32)
        p.orr(X9, X0, X1, "lsl", 8); p.orr(X9, X9, X2, "lsl", 24)
        p.mov_imm(X10, 1); p.orr(X9, X9, X10, "lsl", 32)
        # Hash = ((ch_idx*37) ^ (px_h*13) ^ (style*97)) & 255
        p.mov_imm(X10, 37); p.mul(X11, X0, X10)
        p.mov_imm(X10, 13); p.mul(X12, X1, X10); p.eor(X11, X11, X12)
        p.mov_imm(X10, 97); p.mul(X12, X2, X10); p.eor(X11, X11, X12)
        p.and_imm(X11, X11, 255)
        p.ldr(X27, STATE, ST_PTR_GLYPH_CACHE); p.add(X27, X27, X11, "lsl", GCACHE_SLOT_SHIFT)
        p.ldr(X10, X27, 0); p.cmp(X10, X9); p.beq(".cache_hit")
        p.str(X9, SP, 72)
        p.mov(X3, X27); p.bl("_vec_rasterize_glyph")
        p.ldr(X9, SP, 72); p.str(X9, X27, 0)

        p.label(".cache_hit")
        p.ldr(W9, X27, 8); p.ldr(W10, X27, 12)                    # gw, gh
        p.cbz(X9, ".next_ch")
        # Horizontal centering in monospace cell
        p.mov(X11, X19)
        p.tst_imm(W25, FLG_CODE | FLG_PRE); p.beq(".bx_ok")
        p.subs(X12, X24, X9); p.ble(".bx_ok"); p.add(X11, X11, X12, "lsr", 1)
        p.label(".bx_ok")
        p.stp(X9, X10, SP, 72)         # [SP+72]=gw, [SP+80]=gh
        p.str(X11, SP, 88)             # [SP+88]=draw_x

        # Blit smooth 0..255 alpha bitmap from X27+16 to BUF_FB!
        p.ldr(X14, SP, 56); p.add(X14, X20, X14)                  # base_y = y + y_off
        p.mov_imm(X15, 0)              # gy = 0..gh-1
        p.label(".gy_lp")
        p.ldr(X10, SP, 80); p.cmp(X15, X10); p.bhs(".next_ch")
        p.add(X8, X14, X15); p.ldp(X0, X1, SP, 0)
        p.cmp(X8, X0); p.blt(".gy_nx"); p.cmp(X8, X1); p.bge(".next_ch")
        p.ldr(X12, SP, 16); p.ldr(X13, SP, 32)                    # fb_w, fb_ptr
        p.mul(X7, X8, X12); p.add(X7, X13, X7, "lsl", 2)          # fb_row
        p.ldr(X9, SP, 72); p.mul(X6, X15, X9); p.add_imm(X6, X6, 16); p.add(X6, X27, X6)  # alpha_row
        p.ldr(X11, SP, 88)             # draw_x
        p.mov_imm(X8, 0)               # gx = 0..gw-1
        p.label(".gx_lp")
        p.cmp(X8, X9); p.bhs(".gy_nx")
        p.ldrb_reg(W2, X6, X8); p.cbz(W2, ".gx_nx")
        p.add(X3, X11, X8); p.cmp_imm(X3, 0); p.blt(".gx_nx"); p.cmp(X3, X12); p.bge(".gy_nx")
        p.cmp_imm(W2, 255); p.bne(".gx_bl")
        p.str_reg(W23, X7, X3, scaled=True); p.b(".gx_nx")
        p.label(".gx_bl")
        p.ldr_reg(W1, X7, X3, scaled=True); p.mov(W0, W23)
        p.sub_imm(SP, SP, 32); p.stp(X3, X6, SP, 0); p.str(X7, SP, 16)
        p.bl("_alpha_blend")
        p.ldp(X3, X6, SP, 0); p.ldr(X7, SP, 16); p.add_imm(SP, SP, 32)
        p.str_reg(W0, X7, X3, scaled=True)
        p.label(".gx_nx")
        p.add_imm(X8, X8, 1); p.b(".gx_lp")
        p.label(".gy_nx")
        p.add_imm(X15, X15, 1); p.b(".gy_lp")

        p.label(".next_ch")
        p.ldr(X0, SP, 64); p.mov(X1, X24); p.mov(W2, W25); p.bl("font_char_adv")
        p.add(X19, X19, X0); p.b(".char_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=96)

    # ==================================================================
    # _cat_u64(dst=X0, val=X1) -> X0: dst_end
    # ==================================================================
    with p.func("_cat_u64"):
        p.prologue([X19])
        p.mov(X19, X0); p.bl("itoa_u64"); p.add(X0, X19, X0)
        p.epilogue([X19])

    # ==================================================================
    # render_frame()
    # ==================================================================
    with p.func("render_frame"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)

        p.bl("clock_ms"); p.str(X0, SP, 0)
        p.ldr(X19, STATE, ST_WIN_W); p.ldr(X20, STATE, ST_WIN_H)
        p.sub_imm(X21, X20, CHROME_BOT_H); p.ldr(X22, STATE, ST_SCROLL_Y)

        # 1. Clear viewport
        p.mov_imm(X0, 0); p.mov_imm(X1, CHROME_TOP_H); p.mov(X2, X19)
        p.sub_imm(X3, X21, CHROME_TOP_H); p.ldr(W4, STATE, ST_PAGE_BG); p.bl("_fb_fill_vp")

        # 2. Walk display list
        p.ldr(X23, STATE, ST_PTR_DRAW_CMDS); p.ldr(X24, STATE, ST_DRAW_CNT); p.mov_imm(X25, 0)

        p.label(".cmd_loop")
        p.cmp(X25, X24); p.bhs(".draw_inputs")
        p.add(X26, X23, X25, "lsl", 6)
        p.ldrsw(X27, X26, CMD_OFF_Y); p.sub(X27, X27, X22); p.add_imm(X27, X27, CHROME_TOP_H)
        p.ldrsw(X9, X26, CMD_OFF_H); p.add(X10, X27, X9)
        p.cmp_imm(X10, CHROME_TOP_H); p.ble(".cmd_next")
        p.cmp(X27, X21); p.bge(".cmd_next")

        p.ldr(W0, X26, CMD_OFF_TYPE)
        p.cmp_imm(W0, CMD_TEXT);        p.beq(".do_text")
        p.cmp_imm(W0, CMD_FILL_RECT);   p.beq(".do_fill")
        p.cmp_imm(W0, CMD_BORDER_RECT); p.beq(".do_border")
        p.cmp_imm(W0, CMD_HR_LINE);     p.beq(".do_hr")
        p.cmp_imm(W0, CMD_IMAGE);       p.beq(".do_image")
        p.b(".cmd_next")

        p.label(".do_fill")
        p.ldrsw(X0, X26, CMD_OFF_X); p.mov(X1, X27)
        p.ldrsw(X2, X26, CMD_OFF_W); p.ldrsw(X3, X26, CMD_OFF_H)
        p.ldr(W4, X26, CMD_OFF_BG); p.mov_imm(X5, CHROME_TOP_H); p.mov(X6, X21)
        p.ldr(W7, X26, CMD_OFF_FLAGS); p.bl("fb_fill_rrect_clip"); p.b(".cmd_next")

        p.label(".do_border")
        p.mov(X0, X26); p.mov(X1, X27); p.mov_imm(X2, CHROME_TOP_H); p.mov(X3, X21)
        p.bl("fb_draw_rborder_clip"); p.b(".cmd_next")

        p.label(".do_hr")
        p.ldrsw(X0, X26, CMD_OFF_X); p.mov(X1, X27); p.ldrsw(X2, X26, CMD_OFF_W)
        p.mov_imm(X3, 2); p.ldr(W4, X26, CMD_OFF_FG); p.bl("_fb_fill_vp"); p.b(".cmd_next")

        p.label(".do_text")
        p.ldr(W4, X26, CMD_OFF_BG); p.mov_imm(W1, COLOR_NONE); p.cmp(W4, W1); p.beq(".dt_glyphs")
        p.ldrsw(X0, X26, CMD_OFF_X); p.sub_imm(X0, X0, 2); p.mov(X1, X27)
        p.ldrsw(X2, X26, CMD_OFF_W); p.add_imm(X2, X2, 4); p.ldrsw(X3, X26, CMD_OFF_H)
        p.bl("_fb_fill_vp")

        p.label(".dt_glyphs")
        p.ldrsw(X0, X26, CMD_OFF_X); p.mov(X1, X27)
        p.ldr(X2, X26, CMD_OFF_PTR); p.ldr(W3, X26, CMD_OFF_LEN); p.ldr(W4, X26, CMD_OFF_FG)
        p.ldrsw(X9, X26, CMD_OFF_LINKIDX); p.cmp_imm(X9, 0); p.blt(".dt_nh")
        p.ldr(X10, STATE, ST_HOVER_LINK); p.cmp(X9, X10); p.bne(".dt_nh")
        p.mov_imm(W4, COL_HOVER_LK)
        p.label(".dt_nh")
        p.ldr(W5, X26, CMD_OFF_CHARW); p.ldr(W6, X26, CMD_OFF_FLAGS); p.mov_imm(X7, 1)
        p.bl("fb_draw_text_clip")

        # Live Find-in-Page gold highlight pill
        p.ldr(X9, STATE, ST_FIND_MODE); p.cbz(X9, ".cmd_next")
        p.ldr(X10, STATE, ST_FIND_LEN); p.cbz(X10, ".cmd_next")
        p.mov_imm(X9, 0)
        p.label(".find_hl_loop")
        p.ldr(W11, X26, CMD_OFF_LEN); p.cmp(X9, X11); p.bhs(".cmd_next")
        p.ldr(X0, X26, CMD_OFF_PTR); p.add(X0, X0, X9); p.sub(X1, X11, X9)
        p.ldr(X2, STATE, ST_PTR_STATUS); p.add_imm(X2, X2, FIND_Q_OFF)
        p.ldr(X3, STATE, ST_FIND_LEN); p.str(X9, SP, 8)
        p.bl("find_substr_ci"); p.ldr(X9, SP, 8); p.cmp_imm(X0, 0); p.blt(".cmd_next")
        p.add(X9, X9, X0); p.str(X9, SP, 8)
        p.ldr(X0, X26, CMD_OFF_PTR); p.mov(X1, X9); p.ldr(W2, X26, CMD_OFF_CHARW)
        p.ldr(W3, X26, CMD_OFF_FLAGS); p.bl("text_measure_px")
        p.ldrsw(X12, X26, CMD_OFF_X); p.add(X12, X12, X0); p.str(X12, SP, 16)
        p.ldr(X0, X26, CMD_OFF_PTR); p.ldr(X9, SP, 8); p.add(X0, X0, X9)
        p.ldr(X1, STATE, ST_FIND_LEN); p.ldr(W2, X26, CMD_OFF_CHARW)
        p.ldr(W3, X26, CMD_OFF_FLAGS); p.bl("text_measure_px")
        p.add_imm(X2, X0, 4); p.ldr(X12, SP, 16); p.sub_imm(X0, X12, 2); p.mov(X1, X27)
        p.ldrsw(X3, X26, CMD_OFF_H); p.mov_imm(W4, 0x00FACC15); p.bl("_fb_fill_vp")
        p.ldr(X0, SP, 16); p.mov(X1, X27)
        p.ldr(X9, SP, 8); p.ldr(X2, X26, CMD_OFF_PTR); p.add(X2, X2, X9)
        p.ldr(X3, STATE, ST_FIND_LEN); p.mov_imm(W4, 0x000F172A)
        p.ldr(W5, X26, CMD_OFF_CHARW); p.ldr(W6, X26, CMD_OFF_FLAGS); p.orr_imm(W6, W6, FLG_BOLD)
        p.mov_imm(X7, 1); p.bl("fb_draw_text_clip")
        p.ldr(X9, SP, 8); p.ldr(X10, STATE, ST_FIND_LEN); p.add(X9, X9, X10); p.b(".find_hl_loop")

        # Scaled, Alpha-Composited, Rounded-Corner Image Blitter (Retina-aware!)
        p.label(".do_image")
        p.ldr(X9, X26, CMD_OFF_PTR); p.cbz(X9, ".cmd_next")
        p.ldrsw(X10, X26, CMD_OFF_X); sh_r(X10); p.stp(X9, X10, SP, 8)
        p.ldrsw(X11, X26, CMD_OFF_W); p.ldrsw(X12, X26, CMD_OFF_H); sh_r(X11); sh_r(X12); p.stp(X11, X12, SP, 24)
        p.ldr(W13, X26, CMD_OFF_LEN); p.ldr(W14, X26, CMD_OFF_EXTRA); p.stp(X13, X14, SP, 40)
        p.cbz(X11, ".cmd_next"); p.cbz(X12, ".cmd_next")
        p.cbz(X13, ".cmd_next"); p.cbz(X14, ".cmd_next")
        p.ldr(W0, X26, CMD_OFF_FLAGS); p.mov(X1, X11); p.mov(X2, X12); p.bl("_resolve_radius")
        p.stp(X0, XZR, SP, 56)         # [SP+56]=rad_phys, [SP+64]=dy
        sh_r(X27)                      # screen_y_phys

        p.label(".img_row")
        p.ldr(X9, SP, 64); p.ldr(X12, SP, 32); p.cmp(X9, X12); p.bhs(".cmd_next")
        p.add(X14, X27, X9); p.cmp_imm(X14, CHROME_TOP_H << R_SHIFT); p.blt(".img_rn")
        p.lsl_imm(X15, X21, R_SHIFT) if R_SHIFT else p.mov(X15, X21)
        p.cmp(X14, X15); p.bge(".cmd_next")
        p.mov(X0, X9); p.mov(X1, X12); p.ldr(X2, SP, 56); p.bl("_rrect_row_inset")
        p.mov(X6, X0)
        p.ldr(X9, SP, 64); p.ldp(X10, X12, SP, 40)
        p.ldr(X11, SP, 24); p.ldr(X14, SP, 32)
        p.mul(X0, X9, X12); p.udiv(X0, X0, X14); p.mul(X0, X0, X10)
        p.ldr(X13, SP, 8); p.add(X13, X13, X0, "lsl", 2)
        p.lsl_imm(X5, X19, R_SHIFT) if R_SHIFT else p.mov(X5, X19)  # fb_w
        p.add(X14, X27, X9); p.mul(X14, X14, X5)
        p.ldr(X15, STATE, ST_PTR_FB); p.add(X15, X15, X14, "lsl", 2)
        p.sub(X7, X11, X6); p.ldr(X8, SP, 16)

        p.label(".img_px")
        p.cmp(X6, X7); p.bge(".img_rn")
        p.lsl_imm(X5, X19, R_SHIFT) if R_SHIFT else p.mov(X5, X19)
        p.add(X4, X8, X6); p.cmp_imm(X4, 0); p.blt(".img_pn"); p.cmp(X4, X5); p.bge(".img_rn")
        p.mul(X0, X6, X10); p.udiv(X0, X0, X11); p.ldr_reg(W0, X13, X0, scaled=True)
        p.lsr_imm(X1, X10, 1); p.cmp(X1, X11); p.blo(".img_noavg")
        p.mul(X1, X6, X10); p.add(X1, X1, X10, "lsr", 1); p.udiv(X1, X1, X11)
        p.sub_imm(X2, X10, 1); p.cmp(X1, X2); p.csel(X1, X2, X1, "hi")
        p.ldr_reg(W1, X13, X1, scaled=True)
        p.and_(W2, W0, W1); p.eor(W3, W0, W1); p.lsr_imm(W3, W3, 1)
        p.mov_imm(W5, 0x7F7F7F7F); p.and_(W3, W3, W5); p.add(W0, W2, W3)
        p.label(".img_noavg")
        p.lsr_imm(W2, W0, 24); p.cbnz(W2, ".img_alpha")
        p.str_reg(W0, X15, X4, scaled=True); p.b(".img_pn")
        p.label(".img_alpha")
        p.cmp_imm(W2, 250); p.bhs(".img_pn")
        p.mov_imm(W3, 255); p.sub(W2, W3, W2); p.ldr_reg(W1, X15, X4, scaled=True)
        p.sub_imm(SP, SP, 48)
        p.stp(X4, X6, SP, 0); p.stp(X7, X8, SP, 16); p.stp(X10, X11, SP, 32)
        p.bl("_alpha_blend")
        p.ldp(X4, X6, SP, 0); p.ldp(X7, X8, SP, 16); p.ldp(X10, X11, SP, 32)
        p.add_imm(SP, SP, 48); p.str_reg(W0, X15, X4, scaled=True)
        p.label(".img_pn")
        p.add_imm(X6, X6, 1); p.b(".img_px")
        p.label(".img_rn")
        p.ldr(X9, SP, 64); p.add_imm(X9, X9, 1); p.str(X9, SP, 64); p.b(".img_row")

        p.label(".cmd_next")
        p.add_imm(X25, X25, 1); p.b(".cmd_loop")

        # 2.5 Live Interactive HTML <input> Overlay
        p.label(".draw_inputs")
        p.ldr(X24, STATE, ST_INP_CNT); p.cbz(X24, ".draw_scrollbar")
        p.ldr(X23, STATE, ST_PTR_URL_INPUT); p.add_imm(X23, X23, FORM_INP_OFF); p.mov_imm(X25, 0)
        p.label(".inp_ol_loop")
        p.cmp(X25, X24); p.bhs(".draw_scrollbar")
        p.add(X26, X23, X25, "lsl", 8)
        p.ldr(W0, X26, INP_OFF_SUBMIT); p.tbnz(W0, 0, ".inp_ol_next")
        p.ldr(X9, STATE, ST_INP_FOCUS); p.ldr(W10, X26, INP_OFF_VLEN)
        p.cmp(X25, X9); p.beq(".inp_ol_draw"); p.cbz(W10, ".inp_ol_next")
        p.label(".inp_ol_draw")
        p.ldrsw(X27, X26, INP_OFF_Y); p.sub(X27, X27, X22); p.add_imm(X27, X27, CHROME_TOP_H)
        p.cmp(X27, X21); p.bge(".inp_ol_next")
        p.add_imm(X0, X27, 32); p.cmp_imm(X0, CHROME_TOP_H); p.ble(".inp_ol_next")
        p.ldrsw(X0, X26, INP_OFF_X); p.mov(X1, X27)
        p.ldrsw(X2, X26, INP_OFF_W); p.ldrsw(X3, X26, INP_OFF_H)
        p.mov_imm(W4, 0x000F172A); p.bl("_fb_fill_vp")
        p.ldr(X9, STATE, ST_INP_FOCUS)
        p.mov_imm(W4, 0x0064748B); p.mov_imm(W10, 0x0038BDF8); p.cmp(X25, X9); p.csel(W4, W10, W4, "eq")
        p.mov_imm(X5, 1); p.mov_imm(X10, 2); p.csel(X5, X10, X5, "eq")
        p.ldrsw(X0, X26, INP_OFF_X); p.mov(X1, X27)
        p.ldrsw(X2, X26, INP_OFF_W); p.ldrsw(X3, X26, INP_OFF_H)
        p.mov_imm(X6, CHROME_TOP_H); p.mov(X7, X21); p.bl("fb_draw_border_clip")
        p.ldr(W3, X26, INP_OFF_VLEN); p.cmp_imm(W3, 32); p.mov_imm(W0, 32); p.csel(W3, W0, W3, "hi")
        p.str(X3, SP, 8); p.cbz(W3, ".inp_ol_caret")
        p.ldrsw(X0, X26, INP_OFF_X); p.add_imm(X0, X0, 10); p.add_imm(X1, X27, 7)
        p.add_imm(X2, X26, INP_OFF_VAL); p.mov_imm(W4, 0x00E2E8F0)
        p.mov_imm(X5, 8); p.mov_imm(W6, FLG_CODE); p.mov_imm(X7, 1); p.bl("fb_draw_text_clip")
        p.label(".inp_ol_caret")
        p.ldr(X9, STATE, ST_INP_FOCUS); p.cmp(X25, X9); p.bne(".inp_ol_next")
        p.ldr(X3, SP, 8); p.ldrsw(X0, X26, INP_OFF_X); p.add_imm(X0, X0, 10)
        p.add(X0, X0, X3, "lsl", 3); p.add_imm(X1, X27, 7); p.adr(X2, s_cursor); p.mov_imm(X3, 1)
        p.mov_imm(W4, COL_ACCENT); p.mov_imm(X5, 8); p.mov_imm(W6, FLG_BOLD | FLG_CODE); p.mov_imm(X7, 1)
        p.bl("fb_draw_text_clip")
        p.label(".inp_ol_next")
        p.add_imm(X25, X25, 1); p.b(".inp_ol_loop")

        # 3. Vertical scrollbar
        p.label(".draw_scrollbar")
        p.sub_imm(X23, X21, CHROME_TOP_H)
        p.ldr(X24, STATE, ST_DOC_HEIGHT); p.cmp(X24, X23); p.ble(".draw_chrome")
        p.sub_imm(X0, X19, 10); p.mov_imm(X1, CHROME_TOP_H + 2)
        p.mov_imm(X2, 6); p.sub_imm(X3, X23, 4); p.mov_imm(W4, COL_SCROLL_TRK); p.bl("_fb_fill_chr")
        p.sub_imm(X25, X23, 4); p.mul(X26, X23, X25); p.udiv(X26, X26, X24)
        p.cmp_imm(X26, 28); p.mov_imm(X0, 28); p.csel(X26, X0, X26, "lo")
        p.sub(X27, X25, X26); p.mul(X27, X27, X22); p.sub(X0, X24, X23); p.udiv(X27, X27, X0)
        p.add_imm(X1, X27, CHROME_TOP_H + 2); p.sub_imm(X0, X19, 10)
        p.mov_imm(X2, 6); p.mov(X3, X26); p.mov_imm(W4, COL_SCROLL_THB); p.bl("_fb_fill_chr")

        # 4. Top Browser Chrome (table-driven toolbar buttons!)
        p.label(".draw_chrome")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov(X2, X19); p.mov_imm(X3, CHROME_TOP_H - 1)
        p.mov_imm(W4, COL_CHROME_BG); p.bl("_fb_fill_chr")
        p.mov_imm(X0, 0); p.mov_imm(X1, CHROME_TOP_H - 1); p.mov(X2, X19); p.mov_imm(X3, 1)
        p.mov_imm(W4, COL_CHROME_LINE); p.bl("_fb_fill_chr")

        p.adr(X23, lbl_btn_tbl); p.mov_imm(X24, 5)
        p.label(".btn_lp")
        p.ldrsh(X25, X23, 0); p.cmp_imm(X25, 0); p.bge(".bx_ok"); p.add(X25, X19, X25)
        p.label(".bx_ok")
        p.ldrh(W26, X23, 2)
        p.mov(X0, X25); p.mov_imm(X1, 10); p.mov(X2, X26); p.mov_imm(X3, 32)
        p.ldr(W4, X23, 4); p.bl("_fb_fill_chr")
        p.mov(X0, X25); p.mov_imm(X1, 10); p.mov(X2, X26); p.mov_imm(X3, 32)
        p.ldr(W4, X23, 8); p.mov_imm(X5, 1); p.mov_imm(X6, 0); p.mov(X7, X20); p.bl("fb_draw_border_clip")
        p.ldrb(W3, X23, 16)
        p.sub(X0, X26, X3, "lsl", 3); p.lsr_imm(X0, X0, 1); p.add(X0, X25, X0)
        p.mov_imm(X1, 18); p.add_imm(X2, X23, 17); p.ldr(W4, X23, 12); p.mov_imm(W5, FLG_BOLD)
        p.bl("_fb_txt_chr")
        p.add_imm(X23, X23, 20); p.subs_imm(X24, X24, 1); p.bne(".btn_lp")

        p.sub_imm(X26, X19, 246); p.cmp_imm(X26, 120); p.mov_imm(X0, 120); p.csel(X26, X0, X26, "lt")
        p.mov_imm(X0, 134); p.mov_imm(X1, 10); p.mov(X2, X26); p.mov_imm(X3, 32)
        p.mov_imm(W4, COL_URL_BG); p.bl("_fb_fill_chr")
        p.ldr(X9, STATE, ST_URL_EDITING)
        p.mov_imm(W4, COL_URL_BD); p.mov_imm(W10, COL_URL_FOCUS); p.cmp_imm(X9, 0); p.csel(W4, W10, W4, "ne")
        p.mov_imm(X5, 1); p.mov_imm(X10, 2); p.csel(X5, X10, X5, "ne")
        p.mov_imm(X0, 134); p.mov_imm(X1, 10); p.mov(X2, X26); p.mov_imm(X3, 32)
        p.mov_imm(X6, 0); p.mov(X7, X20); p.bl("fb_draw_border_clip")

        p.ldr(X9, STATE, ST_URL_SCHEME); p.cmp_imm(X9, 2); p.csel(X9, XZR, X9, "hi")
        p.adr(X23, lbl_bdg_tbl); p.add(X23, X23, X9, "lsl", 4)
        p.mov_imm(X0, 140); p.mov_imm(X1, 15); p.mov_imm(X2, 44); p.mov_imm(X3, 22)
        p.ldr(W4, X23, 0); p.bl("_fb_fill_chr")
        p.ldrb(W0, X23, 8); p.mov_imm(X1, 18); p.add_imm(X2, X23, 10); p.ldrb(W3, X23, 9)
        p.ldr(W4, X23, 4); p.mov_imm(W5, FLG_BOLD); p.bl("_fb_txt_chr")

        p.ldr(X9, STATE, ST_URL_EDITING)
        p.ldr(X25, STATE, ST_PTR_URL); p.ldr(X0, STATE, ST_PTR_URL_INPUT)
        p.cmp_imm(X9, 0); p.csel(X25, X0, X25, "ne")
        p.mov(X0, X25); p.bl("strlen"); p.mov(X27, X0)
        p.sub_imm(X9, X26, 72); p.lsr_imm(X9, X9, 3); p.cmp(X27, X9); p.bls(".url_draw")
        p.ldr(X10, STATE, ST_URL_EDITING); p.cbz(X10, ".url_trunc")
        p.sub(X10, X27, X9); p.add(X25, X25, X10)
        p.label(".url_trunc")
        p.mov(X27, X9)
        p.label(".url_draw")
        p.mov_imm(X0, 194); p.mov_imm(X1, 18); p.mov(X2, X25); p.mov(X3, X27)
        p.mov_imm(W4, COL_BTN_FG); p.mov_imm(W5, 0); p.bl("_fb_txt_chr")
        p.ldr(X9, STATE, ST_URL_EDITING); p.cbz(X9, ".draw_status_bar")
        p.mov_imm(X0, 194); p.add(X0, X0, X27, "lsl", 3); p.mov_imm(X1, 18)
        p.adr(X2, s_cursor); p.mov_imm(X3, 1); p.mov_imm(W4, COL_ACCENT); p.mov_imm(W5, FLG_BOLD)
        p.bl("_fb_txt_chr")

        # 5. Bottom Status Bar
        p.label(".draw_status_bar")
        p.bl("clock_ms"); p.ldr(X1, SP, 0); p.sub(X0, X0, X1); p.str(X0, STATE, ST_RENDER_MS)
        p.mov_imm(X0, 0); p.mov(X1, X21); p.mov(X2, X19); p.mov_imm(X3, 1)
        p.mov_imm(W4, COL_CHROME_LINE); p.bl("_fb_fill_chr")
        p.mov_imm(X0, 0); p.add_imm(X1, X21, 1); p.mov(X2, X19); p.mov_imm(X3, CHROME_BOT_H - 1)
        p.mov_imm(W4, COL_CHROME_BG); p.bl("_fb_fill_chr")

        p.ldr(X25, STATE, ST_PTR_STATUS)
        p.ldr(X9, STATE, ST_FIND_MODE); p.cbz(X9, ".sb_chk_hover")
        p.mov_imm(W26, 0x00FACC15)
        p.cmp_imm(X9, 1); p.bne(".sb_find_res")
        p.mov(X0, X25); p.adr(X1, s_find_p); p.bl("strcpy_end")
        p.add_imm(X1, X25, FIND_Q_OFF); p.bl("strcpy_end")
        p.adr(X1, s_cursor); p.bl("strcpy_end"); p.b(".sb_draw_left")

        p.label(".sb_find_res")
        p.mov(X0, X25); p.adr(X1, s_find_q1); p.bl("strcpy_end")
        p.add_imm(X1, X25, FIND_Q_OFF); p.bl("strcpy_end")
        p.adr(X1, s_find_q2); p.bl("strcpy_end")
        p.ldr(X9, STATE, ST_FIND_MATCHES); p.cbnz(X9, ".sb_fr_nz")
        p.adr(X1, s_find_z); p.bl("strcpy_end"); p.b(".sb_draw_left")
        p.label(".sb_fr_nz")
        p.ldr(X1, STATE, ST_FIND_CUR); p.add_imm(X1, X1, 1); p.bl("_cat_u64")
        p.adr(X1, s_find_sl); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_FIND_MATCHES); p.bl("_cat_u64")
        p.adr(X1, s_find_m); p.bl("strcpy_end"); p.b(".sb_draw_left")

        p.label(".sb_chk_hover")
        p.ldr(X9, STATE, ST_HOVER_LINK); p.cmp_imm(X9, 0); p.blt(".sb_normal")
        p.ldr(X10, STATE, ST_PTR_LINKS); p.add(X1, X10, X9, "lsl", 8); p.add_imm(X1, X1, LINK_OFF_HREF)
        p.mov(X0, X25); p.bl("strcpy_end"); p.mov_imm(W26, COL_ACCENT); p.b(".sb_draw_left")

        p.label(".sb_normal")
        p.mov(X0, X25)
        p.ldr(X9, STATE, ST_IS_HTTPS); p.cbz(X9, ".sb_chk_gz")
        p.ldr(X10, STATE, ST_PTR_TLS); p.mov_imm(X11, TLS_CERT_SAN); p.add(X1, X10, X11)
        p.ldrb(W2, X1, 0); p.cbnz(W2, ".sb_emit_tls")
        p.mov_imm(X11, TLS_CERT_SUBJ); p.add(X1, X10, X11)
        p.ldrb(W2, X1, 0); p.cbz(W2, ".sb_chk_gz")
        p.label(".sb_emit_tls")
        p.str(X1, SP, 8)
        p.ldr(W9, X10, TLS_CIPHER); p.mov_imm(W11, 0x1301)
        p.adr(X1, s_sb_tls); p.adr(X2, s_sb_tls_a); p.cmp(W9, W11); p.csel(X1, X2, X1, "eq")
        p.bl("strcpy_end"); p.ldr(X1, SP, 8); p.bl("strcpy_end"); p.adr(X1, s_sb_tls_e); p.bl("strcpy_end")

        p.label(".sb_chk_gz")
        p.ldr(X9, STATE, ST_HTTP_GZIP); p.cbz(X9, ".sb_http_st")
        p.adr(X1, s_sb_gzip); p.bl("strcpy_end")

        p.label(".sb_http_st")
        p.adr(X1, s_sb_http); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_HTTP_STATUS); p.bl("_cat_u64")
        p.ldr(X9, STATE, ST_TITLE_LEN); p.cbz(X9, ".sb_nl_done")
        p.adr(X1, s_sb_sep); p.bl("strcpy_end"); p.ldr(X1, STATE, ST_PTR_TITLE); p.bl("strcpy_end")
        p.label(".sb_nl_done")
        p.mov_imm(W26, COL_STATUS_FG)

        p.label(".sb_draw_left")
        p.mov(X0, X25); p.bl("strlen")
        p.cmp_imm(X0, 86); p.mov_imm(X1, 86); p.csel(X3, X1, X0, "hi")
        p.mov_imm(X0, 12); p.add_imm(X1, X21, 5); p.mov(X2, X25)
        p.mov(W4, W26); p.mov_imm(W5, 0); p.bl("_fb_txt_chr")

        p.ldr(X25, STATE, ST_PTR_SCRATCH)
        p.mov(X0, X25); p.adr(X1, s_sb_pfx); p.bl("strcpy_end")
        p.mov_imm(X1, bin_size_val); p.bl("_cat_u64")
        p.adr(X1, s_sb_bytes); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_LOAD_MS); p.bl("_cat_u64")
        p.adr(X1, s_sb_ms); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_RENDER_MS); p.bl("_cat_u64")
        p.adr(X1, s_sb_ren); p.bl("strcpy_end")
        p.sub(X27, X0, X25)
        p.sub(X0, X19, X27, "lsl", 3); p.sub_imm(X0, X0, 12)
        p.add_imm(X1, X21, 5); p.mov(X2, X25); p.mov(X3, X27)
        p.mov_imm(W4, COL_ACCENT); p.mov_imm(W5, 0); p.bl("_fb_txt_chr")

        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)

    # ==================================================================
    # dump_ppm(path=X0) -> X0: 0 on success, -1 on error (physical fb_w x fb_h)
    # ==================================================================
    with p.func("dump_ppm"):
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X1, X0)
        p.mov_imm(X0, -2 if p.target == "darwin" else AT_FDCWD)
        p.mov_imm(X2, (O_WRONLY | 0x200 | 0x400) if p.target == "darwin" else (O_WRONLY | O_CREAT | O_TRUNC))
        p.mov_imm(X3, 0o644)
        p.syscall(SYS_openat); p.cmp_imm(X0, 0); p.blt(".err")
        p.mov(X19, X0); p.ldr(X20, STATE, ST_PTR_SCRATCH)

        p.ldr(X21, STATE, ST_WIN_W); p.ldr(X22, STATE, ST_WIN_H)
        sh_r(X21); sh_r(X22)

        p.mov(X0, X20); p.adr(X1, s_ppm_p6); p.bl("strcpy_end")
        p.mov(X1, X21); p.bl("_cat_u64")
        p.adr(X1, s_ppm_sp); p.bl("strcpy_end")
        p.mov(X1, X22); p.bl("_cat_u64")
        p.adr(X1, s_ppm_max); p.bl("strcpy_end")
        p.sub(X2, X0, X20); p.mov(X0, X19); p.mov(X1, X20); p.bl("write_all")

        p.ldr(X23, STATE, ST_PTR_FB)
        p.label(".row_loop")
        p.cbz(X22, ".ok")
        p.mov(X9, X20); p.mov(X10, X21)
        p.label(".px_loop")
        p.cbz(X10, ".write_row")
        p.ldr_post(W0, X23, 4); p.lsr_imm(W1, W0, 16); p.lsr_imm(W2, W0, 8)
        p.strb_post(W1, X9, 1); p.strb_post(W2, X9, 1); p.strb_post(W0, X9, 1)
        p.sub_imm(X10, X10, 1); p.b(".px_loop")
        p.label(".write_row")
        p.sub(X2, X9, X20); p.mov(X0, X19); p.mov(X1, X20); p.bl("write_all")
        p.sub_imm(X22, X22, 1); p.b(".row_loop")

        p.label(".ok")
        p.mov(X0, X19); p.syscall(SYS_close); p.mov_imm(X0, 0); p.b(".done")
        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23])
