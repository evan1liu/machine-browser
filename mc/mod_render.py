"""Stage 4: Pure AArch64 machine-code 32bpp framebuffer rasterizer, browser chrome UI & PPM dumper.

Zero graphics libraries (no Cairo/Skia/FreeType/SDL/PNG):
- Embedded 1,520-byte 8x16 bitmap font in `.rodata`
- Clipped rectangle fill, border, scaled bold/italic/underline glyph rendering
- Dark-mode browser chrome: Back/Fwd/Reload buttons, HTTPS/HTTP/FILE badge, URL bar, GO/Home,
  interactive scrollbar, and bottom status bar showing exact binary size & load/render timing!
- Headless `--dump-ppm <path>` binary PPM P6 output via raw `openat`/`write`/`close` syscalls.
"""

from __future__ import annotations
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .font8x16 import build_font8x16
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
    CHROME_TOP_H, CHROME_BOT_H,
)
from .mod_tls import TLS_CIPHER, TLS_CERT_SAN, TLS_CERT_SUBJ
from .mod_html import (
    CMD_TEXT, CMD_FILL_RECT, CMD_BORDER_RECT, CMD_HR_LINE, CMD_IMAGE,
    CMD_OFF_TYPE, CMD_OFF_FLAGS, CMD_OFF_X, CMD_OFF_Y, CMD_OFF_W, CMD_OFF_H,
    CMD_OFF_FG, CMD_OFF_BG, CMD_OFF_PTR, CMD_OFF_LEN, CMD_OFF_CHARW,
    CMD_OFF_LINKIDX, CMD_OFF_EXTRA,
    FLG_BOLD, FLG_ITALIC, FLG_UNDERLINE, FLG_LINK, COLOR_NONE,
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
    """Emit bitmap font `.rodata`, 32bpp software rasterizer, browser chrome, and PPM dumper."""

    font_lbl = p.rodata(build_font8x16(), align=16, name="font_8x16_bitmap", dedup=False)

    s_lt       = p.cstr("<")
    s_gt       = p.cstr(">")
    s_rel      = p.cstr("R")
    s_go       = p.cstr("GO")
    s_home     = p.cstr("~")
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
    # find_substr_ci(hay=X0, hlen=X1, needle=X2, nlen=X3) -> X0: offset >= 0 or -1
    # Case-insensitive substring search in pure AArch64 machine code!
    # ==================================================================
    with p.func("find_substr_ci"):
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.cbz(X22, ".nf")
        p.cmp(X20, X22); p.blo(".nf")
        p.sub(X23, X20, X22)           # max start offset (inclusive)
        p.mov_imm(X20, 0)              # i = 0..X23
        p.label(".loop")
        p.cmp(X20, X23); p.bhi(".nf")
        p.add(X0, X19, X20); p.mov(X1, X21); p.mov(X2, X22); p.bl("memcasecmp")
        p.cbz(X0, ".found")
        p.add_imm(X20, X20, 1); p.b(".loop")
        p.label(".found")
        p.mov(X0, X20); p.b(".done")
        p.label(".nf")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23])

    # ==================================================================
    # fb_fill_rect_clip(x=X0, y=X1, w=X2, h=X3, color=W4, cy0=X5, cy1=X6)
    # Fills rectangle clipped to [0..win_w) x [cy0..cy1) in 32bpp XRGB BUF_FB.
    # ==================================================================
    with p.func("fb_fill_rect_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        # Compute x0=X0, y0=X1, x1=X0+X2, y1=X1+X3
        p.add(X9, X0, X2)              # x1
        p.add(X10, X1, X3)             # y1
        p.ldr(X11, STATE, ST_WIN_W)    # win_w
        p.ldr(X12, STATE, ST_WIN_H)    # win_h

        # Clamp cy0/cy1 to [0..win_h]
        p.cmp_imm(X5, 0); p.csel(X5, XZR, X5, "lt")
        p.cmp(X6, X12);   p.csel(X6, X12, X6, "gt")

        # Clamp x0..x1 to [0..win_w]
        p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt")
        p.cmp(X9, X11);   p.csel(X9, X11, X9, "gt")
        p.cmp(X0, X9);    p.bge(".done")

        # Clamp y0..y1 to [cy0..cy1]
        p.cmp(X1, X5);    p.csel(X1, X5, X1, "lt")
        p.cmp(X10, X6);   p.csel(X10, X6, X10, "gt")
        p.cmp(X1, X10);   p.bge(".done")

        p.sub(X19, X9, X0)             # clipped w
        p.sub(X20, X10, X1)            # clipped h
        p.mov(W21, W4)                 # color
        p.lsl_imm(X22, X11, 2)         # row stride in bytes (win_w * 4)

        # Start row ptr = BUF_FB + (y0 * win_w + x0) * 4
        p.mul(X23, X1, X11)
        p.add(X23, X23, X0)
        p.lsl_imm(X23, X23, 2)
        p.ldr(X24, STATE, ST_PTR_FB)
        p.add(X23, X24, X23)

        p.label(".rloop")
        p.cbz(X20, ".done")
        p.mov(X0, X23)
        p.mov(W1, W21)
        p.mov(X2, X19)
        p.bl("memset32")
        p.add(X23, X23, X22)
        p.sub_imm(X20, X20, 1)
        p.b(".rloop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # ==================================================================
    # fb_draw_border_clip(x=X0, y=X1, w=X2, h=X3, color=W4, thick=X5, cy0=X6, cy1=X7)
    # ==================================================================
    with p.func("fb_draw_border_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.mov(W23, W4); p.mov(X24, X5); p.mov(X25, X6); p.mov(X26, X7)
        p.cbz(X24, ".done")
        # Top edge
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X21); p.mov(X3, X24)
        p.mov(W4, W23); p.mov(X5, X25); p.mov(X6, X26); p.bl("fb_fill_rect_clip")
        # Bottom edge
        p.mov(X0, X19); p.add(X1, X20, X22); p.sub(X1, X1, X24); p.mov(X2, X21); p.mov(X3, X24)
        p.mov(W4, W23); p.mov(X5, X25); p.mov(X6, X26); p.bl("fb_fill_rect_clip")
        # Left edge
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X24); p.mov(X3, X22)
        p.mov(W4, W23); p.mov(X5, X25); p.mov(X6, X26); p.bl("fb_fill_rect_clip")
        # Right edge
        p.add(X0, X19, X21); p.sub(X0, X0, X24); p.mov(X1, X20); p.mov(X2, X24); p.mov(X3, X22)
        p.mov(W4, W23); p.mov(X5, X25); p.mov(X6, X26); p.bl("fb_fill_rect_clip")
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26])

    # ==================================================================
    # fb_draw_text_clip(x=X0, y=X1, ptr=X2, len=X3, color=W4, char_w=X5, flags=W6, cy0=X7, cy1=[SP+0]?)
    # Better: pass cy0 in X7, and derive cy1 from ST_WIN_H - CHROME_BOT_H if cy0 > 0 else ST_WIN_H!
    # Clean 8-arg register call: (x=X0, y=X1, ptr=X2, len=X3, color=W4, char_w=X5, flags=W6, clip_mode=X7)
    #   clip_mode == 0: full screen [0 .. win_h)
    #   clip_mode == 1: page viewport [CHROME_TOP_H .. win_h - CHROME_BOT_H)
    # ==================================================================
    with p.func("fb_draw_text_clip"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)
        p.mov(X19, X0)                 # cur_x
        p.mov(X20, X1)                 # base_y
        p.mov(X21, X2)                 # str ptr
        p.mov(X22, X3)                 # str len
        p.mov(W23, W4)                 # fg color
        p.mov(X24, X5)                 # char_w (8,10,12,16)
        p.mov(W25, W6)                 # flags

        # Compute clip bounds [cy0, cy1] on stack [SP+0], [SP+8], win_w=[SP+16], char_h=[SP+24], fb=[SP+32], font=[SP+40]
        p.ldr(X9, STATE, ST_WIN_H)
        p.cbz(X7, ".clip_full")
        p.mov_imm(X10, CHROME_TOP_H)
        p.sub_imm(X11, X9, CHROME_BOT_H)
        p.b(".clip_st")
        p.label(".clip_full")
        p.mov_imm(X10, 0)
        p.mov(X11, X9)
        p.label(".clip_st")
        p.str(X10, SP, 0)              # cy0
        p.str(X11, SP, 8)              # cy1
        p.ldr(X12, STATE, ST_WIN_W)
        p.str(X12, SP, 16)             # win_w
        p.lsl_imm(X26, X24, 1)         # X26 = char_h = char_w * 2
        p.str(X26, SP, 24)
        p.ldr(X13, STATE, ST_PTR_FB)
        p.str(X13, SP, 32)             # fb base
        p.adr(X14, font_lbl)
        p.str(X14, SP, 40)             # font base

        # Quick vertical reject
        p.add(X0, X20, X26)
        p.cmp(X0, X10); p.ble(".done")
        p.cmp(X20, X11); p.bge(".done")

        # Draw underline across full text span if FLG_UNDERLINE!
        p.tst_imm(W25, FLG_UNDERLINE); p.beq(".char_loop")
        p.mov(X0, X19)
        p.add(X1, X20, X26); p.sub_imm(X1, X1, 2)
        p.mul(X2, X22, X24)
        p.mov_imm(X3, 1)
        p.mov(W4, W23)
        p.ldr(X5, SP, 0)
        p.ldr(X6, SP, 8)
        p.bl("fb_fill_rect_clip")

        p.label(".char_loop")
        p.cbz(X22, ".done")
        p.ldr(X12, SP, 16)             # win_w
        p.cmp(X19, X12); p.bge(".done")

        p.ldrb_post(W0, X21, 1)
        p.sub_imm(X22, X22, 1)
        # Printable ASCII 33..126 (space 32 draws nothing!)
        p.cmp_imm(W0, 33); p.blo(".next_ch")
        p.cmp_imm(W0, 126); p.bhi(".next_ch")

        # Glyph pointer = font_base + (ch - 32) * 16
        p.sub_imm(X0, X0, 32)
        p.ldr(X14, SP, 40)
        p.add(X27, X14, X0, "lsl", 4)  # X27 = glyph[16]

        # Row loop: dy = 0 .. char_h - 1
        p.mov_imm(X9, 0)               # dy
        p.ldr(X10, SP, 0)              # cy0
        p.ldr(X11, SP, 8)              # cy1
        p.ldr(X12, SP, 16)             # win_w
        p.ldr(X13, SP, 32)             # fb base

        p.label(".dy_loop")
        p.cmp(X9, X26); p.bhs(".next_ch")
        p.add(X14, X20, X9)            # py = base_y + dy
        p.cmp(X14, X10); p.blt(".dy_next")
        p.cmp(X14, X11); p.bge(".next_ch")

        # src_y = (dy * 16) / char_h  (= dy if char_h==16, dy>>1 if char_h==32)
        p.lsl_imm(X0, X9, 4)
        p.udiv(X0, X0, X26)
        p.ldrb_reg(W15, X27, X0)       # W15 = 8-bit glyph row bitmap
        p.cbz(W15, ".dy_next")

        # Italic slant: shift top half right by 1px!
        p.mov_imm(X8, 0)
        p.tst_imm(W25, FLG_ITALIC); p.beq(".no_ital")
        p.lsr_imm(X1, X26, 1)
        p.cmp(X9, X1)
        p.cset(X8, "lo")
        p.label(".no_ital")

        # Row framebuffer base = fb + py * win_w * 4
        p.mul(X7, X14, X12)
        p.add(X7, X13, X7, "lsl", 2)

        # Column loop: dx = 0 .. char_w - 1
        p.mov_imm(X6, 0)               # dx
        p.label(".dx_loop")
        p.cmp(X6, X24); p.bhs(".dy_next")
        # src_x = (dx * 8) / char_w
        p.lsl_imm(X0, X6, 3)
        p.udiv(X0, X0, X24)
        p.mov_imm(W1, 7)
        p.sub(W1, W1, W0)              # bit = 7 - src_x
        p.lsr(W2, W15, W1)
        p.tst_imm(W2, 1)
        p.beq(".dx_next")

        p.add(X3, X19, X6)
        p.add(X3, X3, X8)              # px = cur_x + dx + italic_slant
        p.cmp_imm(X3, 0); p.blt(".dx_next")
        p.cmp(X3, X12); p.bge(".dx_next")
        p.str_reg(W23, X7, X3, scaled=True)

        # Bold: also plot px + 1!
        p.tst_imm(W25, FLG_BOLD); p.beq(".dx_next")
        p.add_imm(X3, X3, 1)
        p.cmp(X3, X12); p.bge(".dx_next")
        p.str_reg(W23, X7, X3, scaled=True)

        p.label(".dx_next")
        p.add_imm(X6, X6, 1)
        p.b(".dx_loop")

        p.label(".dy_next")
        p.add_imm(X9, X9, 1)
        p.b(".dy_loop")

        p.label(".next_ch")
        p.add(X19, X19, X24)
        p.b(".char_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)

    # ==================================================================
    # _fb_draw_btn(x=X0, w=X1, bg=W2, bd=W3, lbl=X4, llen=X5, fg=W6)
    # Draws a 32px-tall dark-mode toolbar button at y=10 with centered bold text!
    # ==================================================================
    with p.func("_fb_draw_btn"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(W21, W2); p.mov(W22, W3)
        p.mov(X23, X4); p.mov(X24, X5); p.mov(W25, W6)
        p.ldr(X6, STATE, ST_WIN_H)
        p.mov(X0, X19); p.mov_imm(X1, 10); p.mov(X2, X20); p.mov_imm(X3, 32)
        p.mov(W4, W21); p.mov_imm(X5, 0); p.bl("fb_fill_rect_clip")
        p.ldr(X7, STATE, ST_WIN_H)
        p.mov(X0, X19); p.mov_imm(X1, 10); p.mov(X2, X20); p.mov_imm(X3, 32)
        p.mov(W4, W22); p.mov_imm(X5, 1); p.mov_imm(X6, 0); p.bl("fb_draw_border_clip")
        p.sub(X0, X20, X24, "lsl", 3); p.lsr_imm(X0, X0, 1); p.add(X0, X19, X0)
        p.mov_imm(X1, 18); p.mov(X2, X23); p.mov(X3, X24)
        p.mov(W4, W25); p.mov_imm(X5, 8); p.mov_imm(W6, FLG_BOLD); p.mov_imm(X7, 0)
        p.bl("fb_draw_text_clip")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # render_frame()
    # Renders scrolled page display list + scrollbar + dark-mode chrome + status bar into BUF_FB!
    # ==================================================================
    with p.func("render_frame"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)

        p.bl("clock_ms")
        p.str(X0, SP, 0)               # [SP+0] = render_start_ms

        p.ldr(X19, STATE, ST_WIN_W)    # win_w
        p.ldr(X20, STATE, ST_WIN_H)    # win_h
        p.sub_imm(X21, X20, CHROME_BOT_H)  # viewport bottom Y
        p.ldr(X22, STATE, ST_SCROLL_Y) # scroll_y

        # 1. Clear page viewport with ST_PAGE_BG
        p.mov_imm(X0, 0)
        p.mov_imm(X1, CHROME_TOP_H)
        p.mov(X2, X19)
        p.sub_imm(X3, X21, CHROME_TOP_H)
        p.ldr(W4, STATE, ST_PAGE_BG)
        p.mov_imm(X5, CHROME_TOP_H)
        p.mov(X6, X21)
        p.bl("fb_fill_rect_clip")

        # 2. Walk display list BUF_DRAW_CMDS
        p.ldr(X23, STATE, ST_PTR_DRAW_CMDS)
        p.ldr(X24, STATE, ST_DRAW_CNT)
        p.mov_imm(X25, 0)              # cmd idx

        p.label(".cmd_loop")
        p.cmp(X25, X24); p.bhs(".draw_inputs")
        p.add(X26, X23, X25, "lsl", 6) # X26 = cmd ptr

        # Compute screen_y = cmd.y - scroll_y + CHROME_TOP_H -> X27
        p.ldrsw(X27, X26, CMD_OFF_Y)
        p.sub(X27, X27, X22)
        p.add_imm(X27, X27, CHROME_TOP_H)
        p.ldrsw(X9, X26, CMD_OFF_H)

        # Frustum cull outside [CHROME_TOP_H .. viewport_bot)
        p.add(X10, X27, X9)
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
        p.ldrsw(X0, X26, CMD_OFF_X)
        p.mov(X1, X27)
        p.ldrsw(X2, X26, CMD_OFF_W)
        p.ldrsw(X3, X26, CMD_OFF_H)
        p.ldr(W4, X26, CMD_OFF_BG)
        p.mov_imm(X5, CHROME_TOP_H)
        p.mov(X6, X21)
        p.bl("fb_fill_rect_clip")
        p.b(".cmd_next")

        p.label(".do_border")
        p.ldrsw(X0, X26, CMD_OFF_X)
        p.mov(X1, X27)
        p.ldrsw(X2, X26, CMD_OFF_W)
        p.ldrsw(X3, X26, CMD_OFF_H)
        p.ldr(W4, X26, CMD_OFF_FG)
        p.ldr(W5, X26, CMD_OFF_EXTRA)
        p.mov_imm(X6, CHROME_TOP_H)
        p.mov(X7, X21)
        p.bl("fb_draw_border_clip")
        p.b(".cmd_next")

        p.label(".do_hr")
        p.ldrsw(X0, X26, CMD_OFF_X)
        p.mov(X1, X27)
        p.ldrsw(X2, X26, CMD_OFF_W)
        p.mov_imm(X3, 2)
        p.ldr(W4, X26, CMD_OFF_FG)
        p.mov_imm(X5, CHROME_TOP_H)
        p.mov(X6, X21)
        p.bl("fb_fill_rect_clip")
        p.b(".cmd_next")

        p.label(".do_text")
        # Optional inline bg pill (e.g. <code>)
        p.ldr(W4, X26, CMD_OFF_BG)
        p.mov_imm(W1, COLOR_NONE)
        p.cmp(W4, W1); p.beq(".dt_glyphs")
        p.ldrsw(X0, X26, CMD_OFF_X); p.sub_imm(X0, X0, 2)
        p.mov(X1, X27)
        p.ldrsw(X2, X26, CMD_OFF_W); p.add_imm(X2, X2, 4)
        p.ldrsw(X3, X26, CMD_OFF_H)
        p.mov_imm(X5, CHROME_TOP_H); p.mov(X6, X21)
        p.bl("fb_fill_rect_clip")

        p.label(".dt_glyphs")
        p.ldrsw(X0, X26, CMD_OFF_X)
        p.mov(X1, X27)
        p.ldr(X2, X26, CMD_OFF_PTR)
        p.ldr(W3, X26, CMD_OFF_LEN)
        p.ldr(W4, X26, CMD_OFF_FG)
        # Highlight hovered link!
        p.ldrsw(X9, X26, CMD_OFF_LINKIDX)
        p.cmp_imm(X9, 0); p.blt(".dt_nohov")
        p.ldr(X10, STATE, ST_HOVER_LINK)
        p.cmp(X9, X10); p.bne(".dt_nohov")
        p.mov_imm(W4, COL_HOVER_LK)
        p.label(".dt_nohov")
        p.ldr(W5, X26, CMD_OFF_CHARW)
        p.ldr(W6, X26, CMD_OFF_FLAGS)
        p.mov_imm(X7, 1)               # clip to viewport
        p.bl("fb_draw_text_clip")

        # Live Find-in-Page gold highlight pill over matching substrings!
        p.ldr(X9, STATE, ST_FIND_MODE)
        p.cbz(X9, ".cmd_next")
        p.ldr(X10, STATE, ST_FIND_LEN)
        p.cbz(X10, ".cmd_next")
        p.mov_imm(X9, 0)               # search start offset inside text run
        p.label(".find_hl_loop")
        p.ldr(W11, X26, CMD_OFF_LEN)
        p.cmp(X9, X11); p.bhs(".cmd_next")
        p.ldr(X0, X26, CMD_OFF_PTR); p.add(X0, X0, X9)
        p.sub(X1, X11, X9)
        p.ldr(X2, STATE, ST_PTR_STATUS); p.add_imm(X2, X2, FIND_Q_OFF)
        p.ldr(X3, STATE, ST_FIND_LEN)
        p.str(X9, SP, 8)
        p.bl("find_substr_ci")
        p.ldr(X9, SP, 8)
        p.cmp_imm(X0, 0); p.blt(".cmd_next")
        p.add(X9, X9, X0)              # absolute char offset of match!
        p.str(X9, SP, 8)
        p.ldr(X10, STATE, ST_FIND_LEN)
        p.ldr(W11, X26, CMD_OFF_CHARW)
        p.ldrsw(X12, X26, CMD_OFF_X)
        p.mul(X13, X9, X11); p.add(X12, X12, X13)  # hx
        p.mul(X14, X10, X11)                       # hw
        p.str(X12, SP, 16)
        # Gold background pill (#FACC15)
        p.sub_imm(X0, X12, 2); p.mov(X1, X27)
        p.add_imm(X2, X14, 4); p.ldrsw(X3, X26, CMD_OFF_H)
        p.mov_imm(W4, 0x00FACC15); p.mov_imm(X5, CHROME_TOP_H); p.mov(X6, X21)
        p.bl("fb_fill_rect_clip")
        # High-contrast dark bold text (#0F172A) on top of gold pill
        p.ldr(X0, SP, 16); p.mov(X1, X27)
        p.ldr(X9, SP, 8)
        p.ldr(X2, X26, CMD_OFF_PTR); p.add(X2, X2, X9)
        p.ldr(X3, STATE, ST_FIND_LEN)
        p.mov_imm(W4, 0x000F172A)
        p.ldr(W5, X26, CMD_OFF_CHARW)
        p.ldr(W6, X26, CMD_OFF_FLAGS); p.orr_imm(W6, W6, FLG_BOLD)
        p.mov_imm(X7, 1)
        p.bl("fb_draw_text_clip")
        p.ldr(X9, SP, 8); p.ldr(X10, STATE, ST_FIND_LEN); p.add(X9, X9, X10)
        p.b(".find_hl_loop")

        p.b(".cmd_next")

        # Blit 32bpp decoded image (Stage 5 BMP/PNG!)
        p.label(".do_image")
        p.ldr(X9, X26, CMD_OFF_PTR)    # src pixels (32bpp XRGB)
        p.cbz(X9, ".cmd_next")
        p.ldrsw(X10, X26, CMD_OFF_X)   # dst_x
        p.ldr(W11, X26, CMD_OFF_LEN)   # img_w
        p.ldr(W12, X26, CMD_OFF_EXTRA) # img_h
        p.mov_imm(X13, 0)              # iy
        p.label(".img_row")
        p.cmp(X13, X12); p.bhs(".cmd_next")
        p.add(X14, X27, X13)           # py
        p.cmp_imm(X14, CHROME_TOP_H); p.blt(".img_rnext")
        p.cmp(X14, X21); p.bge(".cmd_next")
        # Clamp copy width to win_w - dst_x
        p.sub(X2, X19, X10)
        p.cmp_imm(X2, 0); p.ble(".cmd_next")
        p.cmp(X11, X2); p.csel(X2, X11, X2, "lo")
        # dst = fb + (py * win_w + dst_x) * 4
        p.mul(X0, X14, X19); p.add(X0, X0, X10); p.lsl_imm(X0, X0, 2)
        p.ldr(X1, STATE, ST_PTR_FB); p.add(X0, X1, X0)
        # src = img_ptr + iy * img_w * 4
        p.mul(X1, X13, X11); p.add(X1, X9, X1, "lsl", 2)
        p.lsl_imm(X2, X2, 2)
        p.str(X9, SP, 8); p.str(X10, SP, 16); p.str(X11, SP, 24); p.str(X12, SP, 32); p.str(X13, SP, 40)
        p.bl("memcpy")
        p.ldr(X9, SP, 8); p.ldr(X10, SP, 16); p.ldr(X11, SP, 24); p.ldr(X12, SP, 32); p.ldr(X13, SP, 40)
        p.label(".img_rnext")
        p.add_imm(X13, X13, 1); p.b(".img_row")

        p.label(".cmd_next")
        p.add_imm(X25, X25, 1)
        p.b(".cmd_loop")

        # 2.5 Live Interactive HTML <input> Form Field Overlay (focused border + typed text + caret!)
        p.label(".draw_inputs")
        p.ldr(X24, STATE, ST_INP_CNT)
        p.cbz(X24, ".draw_scrollbar")
        p.ldr(X23, STATE, ST_PTR_URL_INPUT); p.add_imm(X23, X23, FORM_INP_OFF)
        p.mov_imm(X25, 0)
        p.label(".inp_ol_loop")
        p.cmp(X25, X24); p.bhs(".draw_scrollbar")
        p.add(X26, X23, X25, "lsl", 8)
        p.ldr(W0, X26, INP_OFF_SUBMIT); p.tst_imm(W0, 1); p.bne(".inp_ol_next")
        p.ldr(X9, STATE, ST_INP_FOCUS)
        p.ldr(W10, X26, INP_OFF_VLEN)
        p.cmp(X25, X9); p.beq(".inp_ol_draw")
        p.cbz(W10, ".inp_ol_next")
        p.label(".inp_ol_draw")
        p.ldrsw(X27, X26, INP_OFF_Y); p.sub(X27, X27, X22); p.add_imm(X27, X27, CHROME_TOP_H)
        p.cmp(X27, X21); p.bge(".inp_ol_next")
        p.add_imm(X0, X27, 32); p.cmp_imm(X0, CHROME_TOP_H); p.ble(".inp_ol_next")
        # Interior fill
        p.ldrsw(X0, X26, INP_OFF_X); p.mov(X1, X27)
        p.ldrsw(X2, X26, INP_OFF_W); p.ldrsw(X3, X26, INP_OFF_H)
        p.mov_imm(W4, 0x000F172A); p.mov_imm(X5, CHROME_TOP_H); p.mov(X6, X21)
        p.bl("fb_fill_rect_clip")
        # Border (2px cyan when focused, 1px slate otherwise)
        p.ldr(X9, STATE, ST_INP_FOCUS)
        p.mov_imm(W4, 0x0064748B); p.mov_imm(W10, 0x0038BDF8); p.cmp(X25, X9); p.csel(W4, W10, W4, "eq")
        p.mov_imm(X5, 1); p.mov_imm(X10, 2); p.cmp(X25, X9); p.csel(X5, X10, X5, "eq")
        p.ldrsw(X0, X26, INP_OFF_X); p.mov(X1, X27)
        p.ldrsw(X2, X26, INP_OFF_W); p.ldrsw(X3, X26, INP_OFF_H)
        p.mov_imm(X6, CHROME_TOP_H); p.mov(X7, X21)
        p.bl("fb_draw_border_clip")
        # Typed text (up to 32 visible chars)
        p.ldr(W3, X26, INP_OFF_VLEN)
        p.cmp_imm(W3, 32); p.mov_imm(W0, 32); p.csel(W3, W0, W3, "hi")
        p.str(X3, SP, 8)
        p.cbz(W3, ".inp_ol_caret")
        p.ldrsw(X0, X26, INP_OFF_X); p.add_imm(X0, X0, 10)
        p.add_imm(X1, X27, 7)
        p.add_imm(X2, X26, INP_OFF_VAL)
        p.mov_imm(W4, 0x00E2E8F0); p.mov_imm(X5, 8); p.mov_imm(W6, 0); p.mov_imm(X7, 1)
        p.bl("fb_draw_text_clip")
        p.label(".inp_ol_caret")
        p.ldr(X9, STATE, ST_INP_FOCUS)
        p.cmp(X25, X9); p.bne(".inp_ol_next")
        p.ldr(X3, SP, 8)
        p.ldrsw(X0, X26, INP_OFF_X); p.add_imm(X0, X0, 10); p.add(X0, X0, X3, "lsl", 3)
        p.add_imm(X1, X27, 7); p.adr(X2, s_cursor); p.mov_imm(X3, 1)
        p.mov_imm(W4, COL_ACCENT); p.mov_imm(X5, 8); p.mov_imm(W6, FLG_BOLD); p.mov_imm(X7, 1)
        p.bl("fb_draw_text_clip")
        p.label(".inp_ol_next")
        p.add_imm(X25, X25, 1); p.b(".inp_ol_loop")

        # 3. Vertical scrollbar when doc_h > viewport_h
        p.label(".draw_scrollbar")
        p.sub_imm(X23, X21, CHROME_TOP_H)  # X23 = viewport_h
        p.ldr(X24, STATE, ST_DOC_HEIGHT)
        p.cmp(X24, X23); p.ble(".draw_chrome")
        # Track
        p.sub_imm(X0, X19, 10); p.mov_imm(X1, CHROME_TOP_H + 2)
        p.mov_imm(X2, 6); p.sub_imm(X3, X23, 4)
        p.mov_imm(W4, COL_SCROLL_TRK); p.mov_imm(X5, 0); p.mov(X6, X20)
        p.bl("fb_fill_rect_clip")
        # Thumb height = max(28, (viewport_h * (viewport_h - 4)) / doc_h)
        p.sub_imm(X25, X23, 4)
        p.mul(X26, X23, X25)
        p.udiv(X26, X26, X24)
        p.cmp_imm(X26, 28); p.mov_imm(X0, 28); p.csel(X26, X0, X26, "lo")
        # Thumb Y = CHROME_TOP_H + 2 + (scroll_y * (track_h - thumb_h)) / (doc_h - viewport_h)
        p.sub(X27, X25, X26)
        p.mul(X27, X27, X22)
        p.sub(X0, X24, X23)
        p.udiv(X27, X27, X0)
        p.add_imm(X27, X27, CHROME_TOP_H + 2)
        p.sub_imm(X0, X19, 10); p.mov(X1, X27); p.mov_imm(X2, 6); p.mov(X3, X26)
        p.mov_imm(W4, COL_SCROLL_THB); p.mov_imm(X5, 0); p.mov(X6, X20)
        p.bl("fb_fill_rect_clip")

        # 4. Top Dark-Mode Browser Chrome (y = 0..51)
        p.label(".draw_chrome")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov(X2, X19); p.mov_imm(X3, CHROME_TOP_H - 1)
        p.mov_imm(W4, COL_CHROME_BG); p.mov_imm(X5, 0); p.mov(X6, X20); p.bl("fb_fill_rect_clip")
        p.mov_imm(X0, 0); p.mov_imm(X1, CHROME_TOP_H - 1); p.mov(X2, X19); p.mov_imm(X3, 1)
        p.mov_imm(W4, COL_CHROME_LINE); p.mov_imm(X5, 0); p.mov(X6, X20); p.bl("fb_fill_rect_clip")

        # Toolbar buttons via shared _fb_draw_btn helper
        def draw_btn(bx_reg_or_imm, bw: int, bg: int, bd: int, lbl: str, llen: int, fg: int) -> None:
            if isinstance(bx_reg_or_imm, int):
                p.mov_imm(X0, bx_reg_or_imm)
            else:
                p.mov(X0, bx_reg_or_imm)
            p.mov_imm(X1, bw); p.mov_imm(W2, bg); p.mov_imm(W3, bd)
            p.adr(X4, lbl); p.mov_imm(X5, llen); p.mov_imm(W6, fg)
            p.bl("_fb_draw_btn")

        draw_btn(10, 34, COL_BTN_BG, COL_BTN_BD, s_lt,  1, COL_BTN_FG)
        draw_btn(50, 34, COL_BTN_BG, COL_BTN_BD, s_gt,  1, COL_BTN_FG)
        draw_btn(90, 34, COL_BTN_BG, COL_BTN_BD, s_rel, 1, COL_BTN_FG)
        p.sub_imm(X26, X19, 104)
        draw_btn(X26, 44, COL_GO_BG, COL_ACCENT, s_go,   2, COL_GO_FG)
        p.sub_imm(X26, X19, 54)
        draw_btn(X26, 44, COL_BTN_BG, COL_BTN_BD, s_home, 1, COL_BTN_FG)

        # URL Address Bar (x=134, y=10, w=win_w - 246, h=32)
        p.sub_imm(X26, X19, 246)       # url_bar_w
        p.cmp_imm(X26, 120); p.mov_imm(X0, 120); p.csel(X26, X0, X26, "lt")
        p.mov_imm(X0, 134); p.mov_imm(X1, 10); p.mov(X2, X26); p.mov_imm(X3, 32)
        p.mov_imm(W4, COL_URL_BG); p.mov_imm(X5, 0); p.mov(X6, X20); p.bl("fb_fill_rect_clip")
        p.ldr(X9, STATE, ST_URL_EDITING)
        p.mov_imm(W4, COL_URL_BD); p.mov_imm(W10, COL_URL_FOCUS)
        p.cmp_imm(X9, 0); p.csel(W4, W10, W4, "ne")
        p.mov_imm(X5, 1); p.mov_imm(X10, 2); p.csel(X5, X10, X5, "ne")
        p.mov_imm(X0, 134); p.mov_imm(X1, 10); p.mov(X2, X26); p.mov_imm(X3, 32)
        p.mov_imm(X6, 0); p.mov(X7, X20); p.bl("fb_draw_border_clip")

        # Scheme badge pill inside URL bar (x=140, y=15, w=44, h=22) — shared draw path!
        p.ldr(X9, STATE, ST_URL_SCHEME)
        p.cmp_imm(X9, 1); p.beq(".bdg_tls")
        p.cmp_imm(X9, 2); p.beq(".bdg_file")
        p.mov_imm(W4, COL_HTTP_BG); p.mov_imm(W25, COL_HTTP_FG)
        p.adr(X27, s_http_bdg); p.mov_imm(X24, 4); p.mov_imm(X23, 146); p.b(".bdg_draw")
        p.label(".bdg_tls")
        p.mov_imm(W4, COL_TLS_BG);  p.mov_imm(W25, COL_TLS_FG)
        p.adr(X27, s_tls_bdg);  p.mov_imm(X24, 3); p.mov_imm(X23, 150); p.b(".bdg_draw")
        p.label(".bdg_file")
        p.mov_imm(W4, COL_FILE_BG); p.mov_imm(W25, COL_FILE_FG)
        p.adr(X27, s_file_bdg); p.mov_imm(X24, 4); p.mov_imm(X23, 146)
        p.label(".bdg_draw")
        p.mov_imm(X0, 140); p.mov_imm(X1, 15); p.mov_imm(X2, 44); p.mov_imm(X3, 22)
        p.mov_imm(X5, 0); p.mov(X6, X20); p.bl("fb_fill_rect_clip")
        p.mov(X0, X23); p.mov_imm(X1, 18); p.mov(X2, X27); p.mov(X3, X24)
        p.mov(W4, W25); p.mov_imm(X5, 8); p.mov_imm(W6, FLG_BOLD); p.mov_imm(X7, 0)
        p.bl("fb_draw_text_clip")

        # URL string inside address bar (starts at x=194, max chars = (url_bar_w - 68)/8)
        p.label(".draw_url_txt")
        p.ldr(X9, STATE, ST_URL_EDITING)
        p.cbnz(X9, ".url_ed_src")
        p.ldr(X25, STATE, ST_PTR_URL)
        p.b(".url_meas")
        p.label(".url_ed_src")
        p.ldr(X25, STATE, ST_PTR_URL_INPUT)
        p.label(".url_meas")
        p.mov(X0, X25); p.bl("strlen")
        p.mov(X27, X0)                 # url_len
        p.sub_imm(X9, X26, 72)
        p.lsr_imm(X9, X9, 3)           # max visible chars
        p.cmp(X27, X9); p.bls(".url_draw")
        # When editing long URLs, scroll to show the typed tail & caret '_'!
        p.ldr(X10, STATE, ST_URL_EDITING); p.cbz(X10, ".url_trunc")
        p.sub(X10, X27, X9); p.add(X25, X25, X10)
        p.label(".url_trunc")
        p.mov(X27, X9)
        p.label(".url_draw")
        p.mov_imm(X0, 194); p.mov_imm(X1, 18); p.mov(X2, X25); p.mov(X3, X27)
        p.mov_imm(W4, COL_BTN_FG); p.mov_imm(X5, 8); p.mov_imm(W6, 0); p.mov_imm(X7, 0)
        p.bl("fb_draw_text_clip")
        # Caret '_' when editing URL bar
        p.ldr(X9, STATE, ST_URL_EDITING)
        p.cbz(X9, ".draw_status_bar")
        p.mov_imm(X0, 194); p.add(X0, X0, X27, "lsl", 3)
        p.mov_imm(X1, 18); p.adr(X2, s_cursor); p.mov_imm(X3, 1)
        p.mov_imm(W4, COL_ACCENT); p.mov_imm(X5, 8); p.mov_imm(W6, FLG_BOLD); p.mov_imm(X7, 0)
        p.bl("fb_draw_text_clip")

        # 5. Bottom Status Bar (y = win_h - 26 .. win_h - 1)
        p.label(".draw_status_bar")
        # Record render duration so status bar displays real render ms!
        p.bl("clock_ms")
        p.ldr(X1, SP, 0)
        p.sub(X0, X0, X1)
        p.str(X0, STATE, ST_RENDER_MS)

        p.mov_imm(X0, 0); p.mov(X1, X21); p.mov(X2, X19); p.mov_imm(X3, 1)
        p.mov_imm(W4, COL_CHROME_LINE); p.mov_imm(X5, 0); p.mov(X6, X20); p.bl("fb_fill_rect_clip")
        p.mov_imm(X0, 0); p.add_imm(X1, X21, 1); p.mov(X2, X19); p.mov_imm(X3, CHROME_BOT_H - 1)
        p.mov_imm(W4, COL_CHROME_BG); p.mov_imm(X5, 0); p.mov(X6, X20); p.bl("fb_fill_rect_clip")

        # Left status text: Find bar if active, else hovered link URL, else TLS/GZIP/HTTP status
        p.ldr(X25, STATE, ST_PTR_STATUS)
        p.ldr(X9, STATE, ST_FIND_MODE)
        p.cbz(X9, ".sb_chk_hover")
        p.cmp_imm(X9, 1); p.bne(".sb_find_res")
        # Typing query: "Find: <query>_"
        p.mov(X0, X25); p.adr(X1, s_find_p); p.bl("strcpy_end")
        p.add_imm(X1, X25, FIND_Q_OFF); p.bl("strcpy_end")
        p.adr(X1, s_cursor); p.bl("strcpy_end")
        p.mov_imm(W26, 0x00FACC15)
        p.b(".sb_draw_left")

        p.label(".sb_find_res")
        # Active matches: `Find "<q>": <cur+1>/<total> matches (n=next, Esc=clear)`
        p.mov(X0, X25); p.adr(X1, s_find_q1); p.bl("strcpy_end")
        p.add_imm(X1, X25, FIND_Q_OFF); p.bl("strcpy_end")
        p.adr(X1, s_find_q2); p.bl("strcpy_end"); p.mov(X27, X0)
        p.ldr(X9, STATE, ST_FIND_MATCHES)
        p.cbnz(X9, ".sb_fr_nz")
        p.mov(X0, X27); p.adr(X1, s_find_z); p.bl("strcpy_end")
        p.mov_imm(W26, 0x00FACC15); p.b(".sb_draw_left")
        p.label(".sb_fr_nz")
        p.mov(X0, X27); p.ldr(X1, STATE, ST_FIND_CUR); p.add_imm(X1, X1, 1); p.bl("itoa_u64")
        p.add(X27, X27, X0)
        p.mov(X0, X27); p.adr(X1, s_find_sl); p.bl("strcpy_end"); p.mov(X27, X0)
        p.ldr(X1, STATE, ST_FIND_MATCHES); p.bl("itoa_u64"); p.add(X27, X27, X0)
        p.mov(X0, X27); p.adr(X1, s_find_m); p.bl("strcpy_end")
        p.mov_imm(W26, 0x00FACC15); p.b(".sb_draw_left")

        p.label(".sb_chk_hover")
        p.ldr(X9, STATE, ST_HOVER_LINK)
        p.cmp_imm(X9, 0); p.blt(".sb_normal")
        p.ldr(X10, STATE, ST_PTR_LINKS)
        p.add(X1, X10, X9, "lsl", 8)
        p.add_imm(X1, X1, LINK_OFF_HREF)
        p.mov(X0, X25); p.bl("strcpy_end")
        p.mov_imm(W26, COL_ACCENT)
        p.b(".sb_draw_left")

        p.label(".sb_normal")
        p.mov(X27, X25)
        # If HTTPS with parsed X.509 cert SAN/Subject CN, display `TLS1.3[<cert>] | `
        p.ldr(X9, STATE, ST_IS_HTTPS)
        p.cbz(X9, ".sb_chk_gz")
        p.ldr(X10, STATE, ST_PTR_TLS)
        p.mov_imm(X11, TLS_CERT_SAN); p.add(X1, X10, X11)
        p.ldrb(W0, X1, 0)
        p.cbnz(W0, ".sb_emit_tls")
        p.mov_imm(X11, TLS_CERT_SUBJ); p.add(X1, X10, X11)
        p.ldrb(W0, X1, 0)
        p.cbz(W0, ".sb_chk_gz")
        p.label(".sb_emit_tls")
        p.str(X1, SP, 8)
        p.ldr(W9, X10, TLS_CIPHER); p.mov_imm(W11, 0x1301)
        p.adr(X1, s_sb_tls); p.adr(X2, s_sb_tls_a)
        p.cmp(W9, W11); p.csel(X1, X2, X1, "eq")
        p.mov(X0, X27); p.bl("strcpy_end"); p.mov(X27, X0)
        p.ldr(X1, SP, 8); p.bl("strcpy_end"); p.mov(X27, X0)
        p.adr(X1, s_sb_tls_e); p.bl("strcpy_end"); p.mov(X27, X0)

        p.label(".sb_chk_gz")
        p.ldr(X9, STATE, ST_HTTP_GZIP)
        p.cbz(X9, ".sb_http_st")
        p.mov(X0, X27); p.adr(X1, s_sb_gzip); p.bl("strcpy_end"); p.mov(X27, X0)

        p.label(".sb_http_st")
        p.mov(X0, X27); p.adr(X1, s_sb_http); p.bl("strcpy_end")
        p.mov(X27, X0)
        p.ldr(X1, STATE, ST_HTTP_STATUS); p.bl("itoa_u64")
        p.add(X27, X27, X0)
        p.ldr(X9, STATE, ST_TITLE_LEN)
        p.cbz(X9, ".sb_nl_done")
        p.mov(X0, X27); p.adr(X1, s_sb_sep); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_TITLE); p.bl("strcpy_end")
        p.label(".sb_nl_done")
        p.mov_imm(W26, COL_STATUS_FG)

        p.label(".sb_draw_left")
        p.mov(X0, X25); p.bl("strlen")
        p.cmp_imm(X0, 86); p.mov_imm(X1, 86); p.csel(X3, X1, X0, "hi")
        p.mov_imm(X0, 12); p.add_imm(X1, X21, 5); p.mov(X2, X25)
        p.mov(W4, W26); p.mov_imm(X5, 8); p.mov_imm(W6, 0); p.mov_imm(X7, 0)
        p.bl("fb_draw_text_clip")

        # Right status telemetry: "AArch64 Raw MC | <size> B | <load>ms | <ren>ms ren"
        p.ldr(X25, STATE, ST_PTR_SCRATCH)
        p.mov(X0, X25); p.adr(X1, s_sb_pfx); p.bl("strcpy_end"); p.mov(X26, X0)
        p.mov_imm(X1, bin_size_val)
        p.bl("itoa_u64"); p.add(X26, X26, X0)
        p.mov(X0, X26); p.adr(X1, s_sb_bytes); p.bl("strcpy_end"); p.mov(X26, X0)
        p.ldr(X1, STATE, ST_LOAD_MS); p.bl("itoa_u64"); p.add(X26, X26, X0)
        p.mov(X0, X26); p.adr(X1, s_sb_ms); p.bl("strcpy_end"); p.mov(X26, X0)
        p.ldr(X1, STATE, ST_RENDER_MS); p.bl("itoa_u64"); p.add(X26, X26, X0)
        p.mov(X0, X26); p.adr(X1, s_sb_ren); p.bl("strcpy_end"); p.mov(X26, X0)
        p.sub(X27, X26, X25)           # right_len
        p.sub(X0, X19, X27, "lsl", 3)
        p.sub_imm(X0, X0, 12)
        p.add_imm(X1, X21, 5); p.mov(X2, X25); p.mov(X3, X27)
        p.mov_imm(W4, COL_ACCENT); p.mov_imm(X5, 8); p.mov_imm(W6, 0); p.mov_imm(X7, 0)
        p.bl("fb_draw_text_clip")

        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=48)

    # ==================================================================
    # dump_ppm(path=X0) -> X0: 0 on success, -1 on error
    # Writes binary PPM P6 directly from BUF_FB via raw openat/write/close!
    # ==================================================================
    with p.func("dump_ppm"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0)                 # path

        # openat(AT_FDCWD, path, O_WRONLY|O_CREAT|O_TRUNC, 0644)
        p.mov_imm(X0, AT_FDCWD)
        p.mov(X1, X19)
        p.mov_imm(X2, O_WRONLY | O_CREAT | O_TRUNC)
        p.mov_imm(X3, 0o644)
        p.syscall(SYS_openat)
        p.cmp_imm(X0, 0); p.blt(".err")
        p.mov(X19, X0)                 # fd

        # Format "P6\n<W> <H>\n255\n" in BUF_SCRATCH
        p.ldr(X20, STATE, ST_PTR_SCRATCH)
        p.mov(X0, X20); p.adr(X1, s_ppm_p6); p.bl("strcpy_end"); p.mov(X21, X0)
        p.ldr(X1, STATE, ST_WIN_W); p.bl("itoa_u64"); p.add(X21, X21, X0)
        p.mov(X0, X21); p.adr(X1, s_ppm_sp); p.bl("strcpy_end"); p.mov(X21, X0)
        p.ldr(X1, STATE, ST_WIN_H); p.bl("itoa_u64"); p.add(X21, X21, X0)
        p.mov(X0, X21); p.adr(X1, s_ppm_max); p.bl("strcpy_end"); p.mov(X21, X0)
        p.sub(X2, X21, X20)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("write_all")

        # Stream scanlines converted from XRGB (0x00RRGGBB LE -> B,G,R,0) to R,G,B in BUF_SCRATCH
        p.ldr(X21, STATE, ST_WIN_W)
        p.ldr(X22, STATE, ST_WIN_H)
        p.ldr(X23, STATE, ST_PTR_FB)

        p.label(".row_loop")
        p.cbz(X22, ".ok")
        p.mov(X9, X20)                 # dst rgb row
        p.mov(X10, X21)                # pixels in row
        p.label(".px_loop")
        p.cbz(X10, ".write_row")
        p.ldr_post(W0, X23, 4)         # 0x00RRGGBB
        p.lsr_imm(W1, W0, 16)          # R
        p.lsr_imm(W2, W0, 8)           # G
        p.strb_post(W1, X9, 1)
        p.strb_post(W2, X9, 1)
        p.strb_post(W0, X9, 1)         # B
        p.sub_imm(X10, X10, 1)
        p.b(".px_loop")

        p.label(".write_row")
        p.sub(X2, X9, X20)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("write_all")
        p.sub_imm(X22, X22, 1)
        p.b(".row_loop")

        p.label(".ok")
        p.mov(X0, X19); p.syscall(SYS_close)
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])
