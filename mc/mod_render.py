"""Stage 4+5: Pure AArch64 machine-code 32bpp framebuffer rasterizer, browser chrome UI & PPM dumper.

Zero graphics libraries (no Cairo/Skia/FreeType/SDL/PNG):
- DEFLATE-compressed proportional sans-serif 8x16 bitmap font inflated once at runtime via pure AArch64 inflate
- Smooth bilinear-filtered anti-aliased heading upscaling + centered monospace chrome kerning
- Anti-aliased rounded rectangles (`border-radius` px and %) and partial/rounded borders
- Box-filtered scaled image blitter with true per-pixel alpha compositing & rounded corners
- Dark-mode browser chrome + bottom telemetry bar + headless `--dump-ppm <path>` P6 dumper.
"""

from __future__ import annotations
import struct
import zlib
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .font8x16 import build_font8x16_with_adv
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
    ST_FONT_READY, ST_FONT_BUF, CHROME_TOP_H, CHROME_BOT_H,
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
    """Emit DEFLATE-packed proportional font, smooth 32bpp rasterizer, chrome, and PPM dumper."""

    font_bitmap, _ = build_font8x16_with_adv()
    _fc = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    font_z = _fc.compress(font_bitmap) + _fc.flush()
    font_z_lbl = p.rodata(font_z, align=4, name="font_8x16_deflate", dedup=False)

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

    s_tls_bdg  = p.cstr("TLS")
    s_http_bdg = p.cstr("HTTP")
    s_file_bdg = p.cstr("FILE")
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
    # _resolve_radius(rad_raw=X0, w=X1, h=X2) -> X0: clamped pixel radius
    # ==================================================================
    with p.func("_resolve_radius"):
        p.cbz(X0, ".ret")
        p.cmp(X1, X2); p.csel(X3, X1, X2, "lt")
        p.cmp_imm(X3, 2); p.blt(".z")
        p.tst_imm(X0, LEN_PCT_TAG); p.beq(".cl")
        p.and_imm(X0, X0, 0x7FFF); p.mul(X0, X0, X3); p.mov_imm(X4, 100); p.udiv(X0, X0, X4)
        p.label(".cl")
        p.lsr_imm(X3, X3, 1); p.cmp(X0, X3); p.csel(X0, X3, X0, "gt")
        p.label(".ret")
        p.ret()
        p.label(".z")
        p.mov_imm(X0, 0); p.ret()

    # ==================================================================
    # _rrect_row_inset(dy=X0, h=X1, r=X2) -> X0: horizontal pixel inset (0 if straight band)
    # Shared by fb_fill_rrect_clip, fb_draw_rborder_clip, and .do_image!
    # ==================================================================
    with p.func("_rrect_row_inset"):
        p.prologue([X19, X20])
        p.cbz(X2, ".z")
        p.mov(X19, X2)                 # r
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
    # fb_fill_rect_clip(x=X0, y=X1, w=X2, h=X3, color=W4, cy0=X5, cy1=X6)
    # ==================================================================
    with p.func("fb_fill_rect_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.add(X9, X0, X2); p.add(X10, X1, X3)
        p.ldr(X11, STATE, ST_WIN_W); p.ldr(X12, STATE, ST_WIN_H)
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

    # Tiny tail-call helpers for chrome rendering (saves ~300 B across render_frame!)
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
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(W23, W4); p.mov(X24, X5); p.mov(X25, X6)
        p.mov(X0, X7); p.mov(X1, X21); p.mov(X2, X22); p.bl("_resolve_radius")
        p.mov(X26, X0)
        p.cbnz(X26, ".rounded")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X22)
        p.mov(W4, W23); p.mov(X5, X24); p.mov(X6, X25); p.bl("fb_fill_rect_clip"); p.b(".done")
        p.label(".rounded")
        p.mov_imm(X27, 0)              # dy
        p.label(".rlp")
        p.cmp(X27, X22); p.bge(".done")
        p.add(X9, X20, X27); p.cmp(X9, X24); p.blt(".rnxt"); p.cmp(X9, X25); p.bge(".done")
        p.mov(X0, X27); p.mov(X1, X22); p.mov(X2, X26); p.bl("_rrect_row_inset")
        p.sub(X2, X21, X0, "lsl", 1); p.cmp_imm(X2, 0); p.ble(".rnxt")
        p.add(X0, X19, X0); p.add(X1, X20, X27); p.mov_imm(X3, 1)
        p.mov(W4, W23); p.mov(X5, X24); p.mov(X6, X25); p.bl("fb_fill_rect_clip")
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
        p.mov(X0, X11); p.mov(X1, X21); p.mov(X2, X22); p.bl("_resolve_radius")
        p.mov(X27, X0); p.cbnz(X27, ".rounded")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X22)
        p.mov(W4, W23); p.mov(X5, X26); p.mov(X6, X24); p.mov(X7, X25)
        p.bl("fb_draw_border_clip"); p.b(".done")

        p.label(".rounded")
        p.str(XZR, SP, 0)              # [SP+0] = dy
        p.label(".rlp")
        p.ldr(X9, SP, 0); p.cmp(X9, X22); p.bge(".done")
        p.add(X10, X20, X9); p.cmp(X10, X24); p.blt(".rnxt"); p.cmp(X10, X25); p.bge(".done")
        p.mov(X0, X9); p.mov(X1, X22); p.mov(X2, X27); p.bl("_rrect_row_inset")
        p.str(X0, SP, 8)               # [SP+8] = in_out
        p.ldr(X9, SP, 0)
        p.cmp(X9, X26); p.blt(".full_band")
        p.sub(X1, X22, X26); p.cmp(X9, X1); p.bge(".full_band")
        # Inner inset via _rrect_row_inset(dy - bdw, h - 2*bdw, max(0, r - bdw)) + bdw!
        p.subs(X2, X27, X26); p.csel(X2, XZR, X2, "lt")
        p.sub(X0, X9, X26); p.sub(X1, X22, X26, "lsl", 1); p.bl("_rrect_row_inset")
        p.add(X0, X0, X26); p.ldr(X12, SP, 8)
        p.sub(X14, X0, X12); p.cmp(X14, X26); p.csel(X14, X26, X14, "lt")
        p.str(X14, SP, 16)             # [SP+16] = stroke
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
        # Local helper: draw 1px horizontal span at (X0, X20+X9, w=X2) with color W23, clip [X24,X25)
        p.label(".row_span")
        p.add(X1, X20, X9); p.mov_imm(X3, 1)
        p.mov(W4, W23); p.mov(X5, X24); p.mov(X6, X25); p.b("fb_fill_rect_clip")

    # ==================================================================
    # fb_draw_text_clip(x=X0, y=X1, ptr=X2, len=X3, color=W4, char_w=X5, flags=W6, clip_mode=X7)
    # Lazy-inflates DEFLATE-packed font into STATE+ST_FONT_BUF; centers narrow glyphs in monospace mode!
    # ==================================================================
    with p.func("fb_draw_text_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=96)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(W23, W4); p.mov(X24, X5); p.mov(W25, W6)
        p.cbnz(X7, ".mode_ok"); p.orr_imm(W25, W25, FLG_CODE)
        p.label(".mode_ok")

        # Lazy-inflate DEFLATE-compressed 8x16 font into STATE + ST_FONT_BUF once!
        p.ldr(X9, STATE, ST_FONT_READY); p.cbnz(X9, ".font_ok")
        p.str(X7, SP, 80)
        p.adr(X0, font_z_lbl); p.mov_imm(X1, len(font_z))
        p.add_imm(X2, STATE, ST_FONT_BUF); p.mov_imm(X3, len(font_bitmap))
        p.bl("deflate_inflate")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_FONT_READY)
        p.ldr(X7, SP, 80)
        p.label(".font_ok")

        p.ldr(X9, STATE, ST_WIN_H)
        p.mov_imm(X10, 0); p.mov(X11, X9)
        p.cbz(X7, ".clip_st")
        p.mov_imm(X10, CHROME_TOP_H); p.sub_imm(X11, X9, CHROME_BOT_H)
        p.label(".clip_st")
        p.stp(X10, X11, SP, 0)
        p.ldr(X12, STATE, ST_WIN_W); p.lsl_imm(X26, X24, 1); p.stp(X12, X26, SP, 16)
        p.ldr(X13, STATE, ST_PTR_FB); p.add_imm(X14, STATE, ST_FONT_BUF); p.stp(X13, X14, SP, 32)

        p.add(X0, X20, X26); p.cmp(X0, X10); p.ble(".done")
        p.cmp(X20, X11); p.bge(".done")

        p.tst_imm(W25, FLG_UNDERLINE); p.beq(".char_loop")
        p.mov(X0, X21); p.mov(X1, X22); p.mov(X2, X24); p.mov(W3, W25); p.bl("text_measure_px")
        p.mov(X2, X0); p.mov(X0, X19)
        p.add(X1, X20, X26); p.sub_imm(X1, X1, 2); p.mov_imm(X3, 1)
        p.mov(W4, W23); p.ldp(X5, X6, SP, 0); p.bl("fb_fill_rect_clip")

        p.label(".char_loop")
        p.cbz(X22, ".done")
        p.ldr(X12, SP, 16); p.cmp(X19, X12); p.bge(".done")
        p.ldrb_post(W0, X21, 1); p.sub_imm(X22, X22, 1)
        p.str(X0, SP, 48)
        p.cmp_imm(W0, 33); p.blo(".next_ch")
        p.cmp_imm(W0, 126); p.bhi(".next_ch")

        p.sub_imm(X0, X0, 32)
        p.ldr(X14, SP, 40); p.add(X27, X14, X0, "lsl", 4)

        # Center narrow glyphs inside 8px monospace cells (URL/status bar & <code>/<pre>)!
        p.mov_imm(X5, 0)
        p.tst_imm(W25, FLG_CODE | FLG_PRE); p.beq(".no_mctr")
        p.adr(X1, "font_adv_8"); p.ldrb_reg(W1, X1, X0)
        p.mov_imm(W2, 8); p.subs(W1, W2, W1); p.csel(W1, WZR, W1, "lt")
        p.lsr_imm(X5, X1, 1)
        p.label(".no_mctr")
        p.str(X5, SP, 80)              # mono_x_off

        p.cmp_imm(X24, 12); p.bhs(".smooth_glyph")

        # --- Crisp 1x / 1.25x body & chrome text loop ---
        p.mov_imm(X9, 0)
        p.ldp(X10, X11, SP, 0); p.ldr(X12, SP, 16); p.ldr(X13, SP, 32)
        p.label(".dy_loop")
        p.cmp(X9, X26); p.bhs(".next_ch")
        p.add(X14, X20, X9); p.cmp(X14, X10); p.blt(".dy_next"); p.cmp(X14, X11); p.bge(".next_ch")
        p.lsl_imm(X0, X9, 4); p.udiv(X0, X0, X26)
        p.ldrb_reg(W15, X27, X0); p.cbz(W15, ".dy_next")
        p.ldr(X8, SP, 80)              # start with mono_x_off
        p.tst_imm(W25, FLG_ITALIC); p.beq(".no_ital")
        p.lsr_imm(X1, X26, 1); p.cmp(X9, X1); p.cset(X1, "lo"); p.add(X8, X8, X1)
        p.label(".no_ital")
        p.mul(X7, X14, X12); p.add(X7, X13, X7, "lsl", 2)
        p.mov_imm(X6, 0)
        p.label(".dx_loop")
        p.cmp(X6, X24); p.bhs(".dy_next")
        p.lsl_imm(X0, X6, 3); p.udiv(X0, X0, X24)
        p.mov_imm(W1, 7); p.sub(W1, W1, W0)
        p.lsr(W2, W15, W1); p.tbz(W2, 0, ".dx_next")
        p.add(X3, X19, X6); p.add(X3, X3, X8)
        p.cmp_imm(X3, 0); p.blt(".dx_next"); p.cmp(X3, X12); p.bge(".dx_next")
        p.str_reg(W23, X7, X3, scaled=True)
        p.tst_imm(W25, FLG_BOLD); p.beq(".dx_next")
        p.add_imm(X3, X3, 1); p.cmp(X3, X12); p.bge(".dx_next")
        p.str_reg(W23, X7, X3, scaled=True)
        p.label(".dx_next")
        p.add_imm(X6, X6, 1); p.b(".dx_loop")
        p.label(".dy_next")
        p.add_imm(X9, X9, 1); p.b(".dy_loop")

        # --- Smooth Bilinear Anti-Aliased Display Heading Renderer (char_w >= 12) ---
        p.label(".smooth_glyph")
        p.str(XZR, SP, 56)
        p.label(".sm_dy")
        p.ldr(X9, SP, 56); p.cmp(X9, X26); p.bhs(".next_ch")
        p.add(X14, X20, X9); p.ldp(X10, X11, SP, 0)
        p.cmp(X14, X10); p.blt(".sm_dyn"); p.cmp(X14, X11); p.bge(".next_ch")
        p.lsl_imm(X0, X9, 8); p.udiv(X0, X0, X26)
        p.lsr_imm(X1, X0, 4); p.and_imm(X2, X0, 15)
        p.add_imm(X3, X1, 1); p.cmp_imm(X3, 15); p.mov_imm(X4, 15); p.csel(X3, X4, X3, "hi")
        p.ldrb_reg(W14, X27, X1); p.ldrb_reg(W15, X27, X3)
        p.orr(W0, W14, W15); p.cbz(W0, ".sm_dyn")
        p.str(X2, SP, 64)
        p.ldr(X12, SP, 16); p.ldr(X13, SP, 32)
        p.add(X0, X20, X9); p.mul(X0, X0, X12); p.add(X0, X13, X0, "lsl", 2); p.str(X0, SP, 72)

        p.mov_imm(X6, 0)
        p.label(".sm_dx")
        p.cmp(X6, X24); p.bhs(".sm_dyn")
        p.add(X8, X19, X6); p.cmp_imm(X8, 0); p.blt(".sm_dxn")
        p.ldr(X12, SP, 16); p.cmp(X8, X12); p.bge(".sm_dyn")
        p.lsl_imm(X0, X6, 7); p.udiv(X0, X0, X24)
        p.lsr_imm(X1, X0, 4); p.and_imm(X2, X0, 15)
        p.add_imm(X3, X1, 1); p.cmp_imm(X3, 7); p.mov_imm(X4, 7); p.csel(X3, X4, X3, "hi")
        p.mov_imm(W4, 7); p.sub(W1, W4, W1); p.sub(W3, W4, W3)
        p.mov_imm(W7, 16); p.sub(W7, W7, W2)
        p.lsr(W4, W14, W1); p.and_imm(W4, W4, 1); p.lsr(W5, W14, W3); p.and_imm(W5, W5, 1)
        p.mul(W4, W4, W7); p.madd(W4, W5, W2, W4)
        p.lsr(W5, W15, W1); p.and_imm(W5, W5, 1); p.lsr(W0, W15, W3); p.and_imm(W0, W0, 1)
        p.mul(W5, W5, W7); p.madd(W5, W0, W2, W5)
        p.ldr(X2, SP, 64); p.mov_imm(W7, 16); p.sub(W7, W7, W2)
        p.mul(W4, W4, W7); p.madd(W4, W5, W2, W4)

        p.cmp_imm(W4, 76); p.blo(".sm_dxn")
        p.ldr(X7, SP, 72)
        p.cmp_imm(W4, 140); p.blo(".sm_blend")
        p.mov_imm(X0, 1)
        p.tst_imm(W25, FLG_BOLD); p.beq(".sm_stlp")
        p.mov_imm(X0, 2); p.mov_imm(X1, 4); p.cmp_imm(X24, 20); p.csel(X0, X1, X0, "hs")
        p.label(".sm_stlp")
        p.mov(X1, X8)
        p.label(".sm_s2")
        p.cmp(X1, X12); p.bge(".sm_dxn")
        p.str_reg(W23, X7, X1, scaled=True)
        p.add_imm(X1, X1, 1); p.subs_imm(X0, X0, 1); p.bne(".sm_s2")
        p.b(".sm_dxn")
        p.label(".sm_blend")
        p.sub_imm(W2, W4, 76); p.lsl_imm(W2, W2, 2)
        p.ldr_reg(W1, X7, X8, scaled=True); p.mov(W0, W23)
        p.sub_imm(SP, SP, 32); p.stp(X6, X8, SP, 0); p.stp(X14, X15, SP, 16)
        p.bl("_alpha_blend")
        p.ldp(X6, X8, SP, 0); p.ldp(X14, X15, SP, 16); p.add_imm(SP, SP, 32)
        p.ldr(X7, SP, 72); p.str_reg(W0, X7, X8, scaled=True)

        p.label(".sm_dxn")
        p.add_imm(X6, X6, 1); p.b(".sm_dx")
        p.label(".sm_dyn")
        p.ldr(X9, SP, 56); p.add_imm(X9, X9, 1); p.str(X9, SP, 56); p.b(".sm_dy")

        p.label(".next_ch")
        p.ldr(X0, SP, 48); p.mov(X1, X24); p.mov(W2, W25); p.bl("font_char_adv")
        p.add(X19, X19, X0); p.b(".char_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=96)

    # ==================================================================
    # _cat_u64(dst=X0, val=X1) -> X0: dst_end (used by render_frame & dump_ppm!)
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

        # Scaled, Alpha-Composited, Rounded-Corner Image Blitter (reuses _rrect_row_inset!)
        p.label(".do_image")
        p.ldr(X9, X26, CMD_OFF_PTR); p.cbz(X9, ".cmd_next")
        p.ldrsw(X10, X26, CMD_OFF_X); p.stp(X9, X10, SP, 8)
        p.ldrsw(X11, X26, CMD_OFF_W); p.ldrsw(X12, X26, CMD_OFF_H); p.stp(X11, X12, SP, 24)
        p.ldr(W13, X26, CMD_OFF_LEN); p.ldr(W14, X26, CMD_OFF_EXTRA); p.stp(X13, X14, SP, 40)
        p.cbz(X11, ".cmd_next"); p.cbz(X12, ".cmd_next")
        p.cbz(X13, ".cmd_next"); p.cbz(X14, ".cmd_next")
        p.ldr(W0, X26, CMD_OFF_FLAGS); p.mov(X1, X11); p.mov(X2, X12); p.bl("_resolve_radius")
        p.stp(X0, XZR, SP, 56)         # [SP+56]=rad, [SP+64]=dy

        p.label(".img_row")
        p.ldr(X9, SP, 64); p.ldr(X12, SP, 32); p.cmp(X9, X12); p.bhs(".cmd_next")
        p.add(X14, X27, X9); p.cmp_imm(X14, CHROME_TOP_H); p.blt(".img_rn")
        p.cmp(X14, X21); p.bge(".cmd_next")
        p.mov(X0, X9); p.mov(X1, X12); p.ldr(X2, SP, 56); p.bl("_rrect_row_inset")
        p.mov(X6, X0)                  # dx = inset
        p.ldr(X9, SP, 64); p.ldp(X10, X12, SP, 40)  # src_w, src_h
        p.ldr(X11, SP, 24); p.ldr(X14, SP, 32)      # disp_w, disp_h
        p.mul(X0, X9, X12); p.udiv(X0, X0, X14); p.mul(X0, X0, X10)
        p.ldr(X13, SP, 8); p.add(X13, X13, X0, "lsl", 2)  # src_row_ptr
        p.add(X14, X27, X9); p.mul(X14, X14, X19)
        p.ldr(X15, STATE, ST_PTR_FB); p.add(X15, X15, X14, "lsl", 2)  # fb_row_ptr
        p.sub(X7, X11, X6); p.ldr(X8, SP, 16)       # dx_end, dst_x

        p.label(".img_px")
        p.cmp(X6, X7); p.bge(".img_rn")
        p.add(X4, X8, X6); p.cmp_imm(X4, 0); p.blt(".img_pn"); p.cmp(X4, X19); p.bge(".img_rn")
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

        p.ldr(X9, STATE, ST_URL_SCHEME)
        p.cmp_imm(X9, 1); p.beq(".bdg_tls"); p.cmp_imm(X9, 2); p.beq(".bdg_file")
        p.mov_imm(W4, COL_HTTP_BG); p.mov_imm(W25, COL_HTTP_FG)
        p.adr(X27, s_http_bdg); p.mov_imm(X24, 4); p.mov_imm(X23, 146); p.b(".bdg_draw")
        p.label(".bdg_tls")
        p.mov_imm(W4, COL_TLS_BG);  p.mov_imm(W25, COL_TLS_FG)
        p.adr(X27, s_tls_bdg);  p.mov_imm(X24, 3); p.mov_imm(X23, 150); p.b(".bdg_draw")
        p.label(".bdg_file")
        p.mov_imm(W4, COL_FILE_BG); p.mov_imm(W25, COL_FILE_FG)
        p.adr(X27, s_file_bdg); p.mov_imm(X24, 4); p.mov_imm(X23, 146)
        p.label(".bdg_draw")
        p.mov_imm(X0, 140); p.mov_imm(X1, 15); p.mov_imm(X2, 44); p.mov_imm(X3, 22); p.bl("_fb_fill_chr")
        p.mov(X0, X23); p.mov_imm(X1, 18); p.mov(X2, X27); p.mov(X3, X24)
        p.mov(W4, W25); p.mov_imm(W5, FLG_BOLD); p.bl("_fb_txt_chr")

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
    # dump_ppm(path=X0) -> X0: 0 on success, -1 on error
    # ==================================================================
    with p.func("dump_ppm"):
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X1, X0)
        p.mov_imm(X0, -2 if p.target == "darwin" else AT_FDCWD)
        p.mov_imm(X2, (O_WRONLY | 0x200 | 0x400) if p.target == "darwin" else (O_WRONLY | O_CREAT | O_TRUNC))
        p.mov_imm(X3, 0o644)
        p.syscall(SYS_openat); p.cmp_imm(X0, 0); p.blt(".err")
        p.mov(X19, X0); p.ldr(X20, STATE, ST_PTR_SCRATCH)

        p.mov(X0, X20); p.adr(X1, s_ppm_p6); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_WIN_W); p.bl("_cat_u64")
        p.adr(X1, s_ppm_sp); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_WIN_H); p.bl("_cat_u64")
        p.adr(X1, s_ppm_max); p.bl("strcpy_end")
        p.sub(X2, X0, X20); p.mov(X0, X19); p.mov(X1, X20); p.bl("write_all")

        p.ldr(X21, STATE, ST_WIN_W); p.ldr(X22, STATE, ST_WIN_H); p.ldr(X23, STATE, ST_PTR_FB)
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
