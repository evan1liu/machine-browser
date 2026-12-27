"""Compact Modern CSS3 Engine in Pure AArch64 Machine Code.

Implements in tight, table-driven 32-bit ARMv8-A machine code (zero libc, zero external libraries):
  - External `<link rel="stylesheet" href="...">` fetcher over TCP/TLS 1.3 + local `file://`
  - CSS Custom Properties (`:root { --var: val; }` + `var(--name, fallback)` resolution)
  - `@layer` unwrapping & viewport-aware `@media` evaluation (`width>=`/`min-width`/`width<=`/`max-width`/`height<=`)
  - Full CSS colors: `#RGB`, `#RGBA`, `#RRGGBB`, `#RRGGBBAA`, `rgb()`, `rgba()`, `color-mix()`,
    `linear-gradient()`, `light-dark()`, `inherit`, `transparent`, and standard named colors
  - CSS math & responsive units: `clamp()`, `min()`, `max()`, `calc()`, `px`, `em`, `rem`, `vw`, `vh`/`svh`, `ch`, `%`
  - Compound (`.a.b`, `tag.cls`), descendant (`A B`), child (`A > B`), and attribute (`[attr=val]`)
    selectors with 3-tier specificity cascade (`tag` < `class` < `compound/descendant/attr/id`).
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
from .state import (
    ST_WIN_W, ST_WIN_H, ST_URL_SCHEME, ST_PTR_SCRATCH,
    ST_PTR_CSS_RULES, ST_CSS_RULE_CNT, CAP_CSS_RULES,
    ST_PTR_CSS_VARS, ST_CSS_VAR_CNT, CAP_CSS_VARS, ST_CSS_FETCH_CNT,
    ST_PTR_IMG_POOL, CHROME_TOP_H, CHROME_BOT_H,
)
from .mod_img import IMG_TMP_FILE

COLOR_NONE    = 0xFF000000
COLOR_INHERIT = 0xFE000000

DISP_INLINE       = 0
DISP_BLOCK        = 1
DISP_NONE         = 2
DISP_FLEX         = 3
DISP_INLINE_FLEX  = 4
DISP_INLINE_BLOCK = 5
DISP_GRID         = 6

LEN_CH_TAG   = 0x40000000
LEN_PCT_TAG  = 0x8000

CVAR_SIZE    = 128
CVAR_OFF_VAL = 48

RULE_SIZE    = 256
RULE_OFF_SEL  = 0x00
RULE_OFF_SPEC = 0x78
RULE_OFF_MASK = 0x7C

RULE_OFF_COLOR    = 0x80   # bit 0
RULE_OFF_BG       = 0x84   # bit 1
RULE_OFF_FSIZE    = 0x88   # bit 2
RULE_OFF_MAR_TOP  = 0x8C   # bit 3
RULE_OFF_MAR_X    = 0x90   # bit 4
RULE_OFF_PAD_Y    = 0x94   # bit 5
RULE_OFF_PAD_X    = 0x98   # bit 6
RULE_OFF_BDW      = 0x9C   # bit 7
RULE_OFF_DISP     = 0xA0   # bit 8
RULE_OFF_ALIGN    = 0xA4   # bit 9
RULE_OFF_WIDTH    = 0xA8   # bit 10
RULE_OFF_BOLD     = 0xAC   # bit 11
RULE_OFF_BDCOL    = 0xB0   # bit 12
RULE_OFF_MAR_BOT  = 0xB4   # bit 13
RULE_OFF_HEIGHT   = 0xB8   # bit 14
RULE_OFF_MIN_H    = 0xBC   # bit 15
RULE_OFF_RADIUS   = 0xC0   # bit 16
RULE_OFF_GAP      = 0xC4   # bit 17
RULE_OFF_FLEX_DIR = 0xC8   # bit 18
RULE_OFF_JUSTIFY  = 0xCC   # bit 19
RULE_OFF_ALIGN_IT = 0xD0   # bit 20
RULE_OFF_TEXT_XF  = 0xD4   # bit 21
RULE_OFF_TEXT_DEC = 0xD8   # bit 22
RULE_OFF_LIST_ST  = 0xDC   # bit 23
RULE_OFF_OVERFLOW = 0xE0   # bit 24
RULE_OFF_POSITION = 0xE4   # bit 25
RULE_OFF_MAX_W    = 0xE8   # bit 26
RULE_OFF_GRID_COL = 0xEC   # bit 27
RULE_NUM_PROPS    = 28

CSS_M_COLOR    = 1 << 0
CSS_M_BG       = 1 << 1
CSS_M_FSIZE    = 1 << 2
CSS_M_MAR_TOP  = 1 << 3
CSS_M_MAR_X    = 1 << 4
CSS_M_PAD_Y    = 1 << 5
CSS_M_PAD_X    = 1 << 6
CSS_M_BDW      = 1 << 7
CSS_M_DISP     = 1 << 8
CSS_M_ALIGN    = 1 << 9
CSS_M_WIDTH    = 1 << 10
CSS_M_BOLD     = 1 << 11
CSS_M_BDCOL    = 1 << 12
CSS_M_MAR_BOT  = 1 << 13
CSS_M_HEIGHT   = 1 << 14
CSS_M_MIN_H    = 1 << 15
CSS_M_RADIUS   = 1 << 16
CSS_M_GAP      = 1 << 17
CSS_M_FLEX_DIR = 1 << 18
CSS_M_JUSTIFY  = 1 << 19
CSS_M_ALIGN_IT = 1 << 20
CSS_M_TEXT_XF  = 1 << 21
CSS_M_TEXT_DEC = 1 << 22
CSS_M_LIST_ST  = 1 << 23
CSS_M_OVERFLOW = 1 << 24
CSS_M_POSITION = 1 << 25
CSS_M_MAX_W    = 1 << 26
CSS_M_GRID_COL = 1 << 27

SF_SIZE        = 160
SF_TAG         = 0x00
SF_CLASS       = 0x10
SF_ID          = 0x40
LAY_STACK_BASE = 0x1000
LAY_VARS       = 0x3B00
LV_DEPTH       = 0x18


def emit_css(p: Program, has_net: bool = True) -> None:
    """Emit table-driven modern CSS3 engine in compact raw AArch64 machine code."""

    named_colors = [
        ("white", 0xFFFFFF), ("black", 0x000000), ("red", 0xEF4444),
        ("green", 0x22C55E), ("blue", 0x3B82F6), ("gray", 0x6B7280),
        ("grey", 0x6B7280), ("silver", 0xCBD5E1), ("yellow", 0xEAB308),
        ("orange", 0xF97316), ("purple", 0xA855F7), ("cyan", 0x06B6D4),
        ("navy", 0x1E3A8A), ("teal", 0x14B8A6), ("maroon", 0x991B1B),
        ("lightgray", 0xE5E7EB), ("lightgrey", 0xE5E7EB), ("darkgray", 0x374151),
        ("transparent", COLOR_NONE), ("none", COLOR_NONE),
        ("inherit", COLOR_INHERIT), ("currentcolor", COLOR_INHERIT),
    ]
    color_tbl = bytearray()
    for name, rgb in named_colors:
        nb = name.encode("ascii")
        color_tbl += struct.pack("<BI", len(nb), rgb) + nb
    color_tbl += b"\x00"
    lbl_color_tbl = p.rodata(bytes(color_tbl), align=1, name="css_named_colors", dedup=False)

    # Compact property table: [u8 len, u8 kind, u8 bit, name[len]]
    # kind: 0=color, 1=len, 2=enum(table!), 3=fweight, 4=margin, 5=padding,
    #       6=border(all), 7=border-top, 8=border-bot, 9=radius, 10=margin-inline,
    #       11=2len(mblk/pblk/gap), 12=grid-cols
    # Note: for kind==11, bit encodes sub-op: 3=margin-block, 5=padding-block, 17=gap!
    css_prop_defs = [
        ("color",                 0,  0), ("background-color",      0,  1),
        ("background",            0,  1), ("border-color",          0, 12),
        ("font-size",             1,  2), ("margin-top",            1,  3),
        ("margin-bottom",         1, 13), ("margin-left",           1,  4),
        ("padding-top",           1,  5), ("padding-bottom",        1,  5),
        ("padding-left",          1,  6), ("padding-inline",        1,  6),
        ("height",                1, 14), ("min-height",            1, 15),
        ("width",                 1, 10), ("max-width",             1, 26),
        ("display",               2,  8), ("text-align",            2,  9),
        ("flex-direction",        2, 18), ("justify-content",       2, 19),
        ("align-items",           2, 20), ("text-transform",        2, 21),
        ("text-decoration",       2, 22), ("list-style",            2, 23),
        ("list-style-type",       2, 23), ("overflow",              2, 24),
        ("position",              2, 25),
        ("font-weight",           3, 11), ("margin",                4,  3),
        ("padding",               5,  5), ("border",                6,  7),
        ("border-top",            7,  7), ("border-bottom",         8,  7),
        ("border-radius",         9, 16), ("margin-inline",        10,  4),
        ("margin-block",         11,  3), ("padding-block",        11,  5),
        ("gap",                  11, 17), ("column-gap",           11, 17),
        ("grid-template-columns",12, 27),
    ]
    css_prop_tbl = bytearray()
    for pname, kind, bit in css_prop_defs:
        nb = pname.encode("ascii")
        css_prop_tbl += bytes([len(nb), kind, bit]) + nb
    css_prop_tbl += b"\x00"
    lbl_css_prop_tbl = p.rodata(bytes(css_prop_tbl), align=1, name="css_prop_defs", dedup=False)

    # ONE packed keyword-enum table for ALL 10 CSS enum properties: [u8 bit, u8 val, u8 len, name[len]] + [0]!
    # Replaces 250+ instructions of repetitive branches with one 22-instruction lookup loop!
    enum_defs = [
        (8, DISP_NONE, "none"), (8, DISP_INLINE_FLEX, "inline-flex"), (8, DISP_INLINE_BLOCK, "inline-block"),
        (8, DISP_FLEX, "flex"), (8, DISP_GRID, "grid"), (8, DISP_BLOCK, "block"), (8, DISP_INLINE, "inline"),
        (9, 1, "center"), (9, 2, "right"),
        (18, 1, "column"), (18, 0, "row"),
        (19, 1, "center"), (19, 2, "space-between"), (19, 3, "flex-end"), (19, 3, "end"),
        (20, 1, "center"), (20, 2, "flex-end"), (20, 2, "end"),
        (21, 1, "uppercase"), (21, 2, "lowercase"),
        (22, 2, "underline"), (22, 1, "none"), (22, 1, "inherit"),
        (23, 1, "none"),
        (24, 1, "hidden"), (24, 1, "clip"),
        (25, 1, "absolute"), (25, 2, "fixed"),
    ]
    enum_tbl = bytearray()
    for bit, val, kw in enum_defs:
        kb = kw.encode("ascii")
        enum_tbl += bytes([bit, val, len(kb)]) + kb
    enum_tbl += b"\x00"
    lbl_enum_tbl = p.rodata(bytes(enum_tbl), align=1, name="css_enum_defs", dedup=False)

    # Compact @media query check table: [u8 mode (0=reject, 1=w>=, 2=w<=, 3=h<=, 4=accept), u8 len, kw[len]] + [0]
    media_defs = [
        (0, "print"), (0, "reduced"), (0, "light"),
        (3, "height<="), (1, "width>="), (1, "min-width"),
        (2, "width<="), (2, "max-width"), (4, "screen"),
    ]
    media_tbl = bytearray()
    for mode, kw in media_defs:
        kb = kw.encode("ascii")
        media_tbl += bytes([mode, len(kb)]) + kb
    media_tbl += b"\x00"
    lbl_media_tbl = p.rodata(bytes(media_tbl), align=1, name="css_media_defs", dedup=False)

    s_var_pfx   = p.cstr("var(")
    s_rgb_pfx   = p.cstr("rgb")
    s_cmix_pfx  = p.cstr("color-mix(")
    s_lgrad_pfx = p.cstr("linear-gradient(")
    s_ldark_pfx = p.cstr("light-dark(")
    s_clamp_pfx = p.cstr("clamp(")
    s_min_pfx   = p.cstr("min(")
    s_max_pfx   = p.cstr("max(")
    s_calc_pfx  = p.cstr("calc(")
    s_initial   = p.cstr("initial")
    s_layer     = p.cstr("@layer")
    s_media     = p.cstr("@media")
    s_props_kw  = p.cstr("properties")
    s_where     = p.cstr(":where(")
    s_root      = p.cstr(":root")
    s_host      = p.cstr(":host")
    s_html      = p.cstr("html")
    s_link_ps   = p.cstr(":link")
    s_vis_ps    = p.cstr(":visited")
    s_bold      = p.cstr("bold")
    s_auto      = p.cstr("auto")
    s_repeat    = p.cstr("repeat(")
    s_http_p    = p.cstr("http://")
    s_https_p   = p.cstr("https://")
    s_file_p    = p.cstr("file://")

    # ==================================================================
    # _css_pfx(ptr=X0, len=X1, cstr=X2, plen=X3) -> X0: 0 if len>=plen and memcasecmp==0 else 1
    # ==================================================================
    with p.func("_css_pfx"):
        p.cmp(X1, X3); p.blo(".no")
        p.mov(X1, X2); p.mov(X2, X3); p.b("memcasecmp")
        p.label(".no")
        p.mov_imm(X0, 1); p.ret()

    # ==================================================================
    # _css_find_ci(hay=X0, hlen=X1, needle=X2, nlen=X3) -> X0: ptr or 0
    # ==================================================================
    with p.func("_css_find_ci"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.cmp(X20, X22); p.blo(".nf")
        p.sub(X20, X20, X22)
        p.label(".lp")
        p.mov(X0, X19); p.mov(X1, X21); p.mov(X2, X22); p.bl("memcasecmp")
        p.cbz(X0, ".hit"); p.cbz(X20, ".nf")
        p.add_imm(X19, X19, 1); p.sub_imm(X20, X20, 1); p.b(".lp")
        p.label(".hit")
        p.mov(X0, X19); p.b(".dn")
        p.label(".nf")
        p.mov_imm(X0, 0)
        p.label(".dn")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # _css_next_tok(cur=X0, end=X1) -> X0: start (0=none), X1: len, X2: next_cur
    # ==================================================================
    with p.func("_css_next_tok"):
        p.label(".sp")
        p.cmp(X0, X1); p.bhs(".none")
        p.ldrb(W3, X0, 0); p.cmp_imm(W3, ord(" ")); p.bhi(".st")
        p.add_imm(X0, X0, 1); p.b(".sp")
        p.label(".st")
        p.mov(X4, X0); p.mov_imm(X5, 0)
        p.label(".sc")
        p.cmp(X0, X1); p.bhs(".end")
        p.ldrb(W3, X0, 0)
        p.cmp_imm(W3, ord("(")); p.bne(".cp"); p.add_imm(X5, X5, 1); p.b(".adv")
        p.label(".cp")
        p.cmp_imm(W3, ord(")")); p.bne(".ws"); p.cbz(X5, ".adv"); p.sub_imm(X5, X5, 1); p.b(".adv")
        p.label(".ws")
        p.cbnz(X5, ".adv"); p.cmp_imm(W3, ord(" ")); p.bls(".end")
        p.label(".adv")
        p.add_imm(X0, X0, 1); p.b(".sc")
        p.label(".end")
        p.mov(X2, X0); p.sub(X1, X0, X4); p.mov(X0, X4); p.ret()
        p.label(".none")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov_imm(X2, 0); p.ret()

    # ==================================================================
    # _css_split_arg(cur=X0, end=X1) -> X0: start, X1: len, X2: next_cur
    # ==================================================================
    with p.func("_css_split_arg"):
        p.label(".lt")
        p.cmp(X0, X1); p.bhs(".em")
        p.ldrb(W3, X0, 0); p.cmp_imm(W3, ord(" ")); p.bhi(".st")
        p.add_imm(X0, X0, 1); p.b(".lt")
        p.label(".st")
        p.mov(X4, X0); p.mov_imm(X5, 0)
        p.label(".lp")
        p.cmp(X0, X1); p.bhs(".got")
        p.ldrb(W3, X0, 0)
        p.cmp_imm(W3, ord("(")); p.bne(".cp"); p.add_imm(X5, X5, 1); p.b(".inc")
        p.label(".cp")
        p.cmp_imm(W3, ord(")")); p.bne(".cm"); p.cbz(X5, ".got"); p.sub_imm(X5, X5, 1); p.b(".inc")
        p.label(".cm")
        p.cbnz(X5, ".inc"); p.cmp_imm(W3, ord(",")); p.beq(".got")
        p.label(".inc")
        p.add_imm(X0, X0, 1); p.b(".lp")
        p.label(".got")
        p.mov(X2, X0); p.cmp(X2, X1); p.bhs(".rt"); p.add_imm(X2, X2, 1)
        p.label(".rt")
        p.sub(X1, X0, X4)
        p.label(".rtl")
        p.cbz(X1, ".ok"); p.sub_imm(X6, X1, 1); p.ldrb_reg(W3, X4, X6)
        p.cmp_imm(W3, ord(" ")); p.bhi(".ok"); p.sub_imm(X1, X1, 1); p.b(".rtl")
        p.label(".ok")
        p.mov(X0, X4); p.ret()
        p.label(".em")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov_imm(X2, 0); p.ret()

    # ==================================================================
    # _css_set_prop(rule=X21, bit=W0, val=W1): 6-instruction shared property setter!
    # ==================================================================
    with p.func("_css_set_prop"):
        p.add_imm(X9, X0, RULE_OFF_COLOR >> 2)
        p.str_reg(W1, X21, X9, scaled=True)
        p.mov_imm(W9, 1); p.lsl(W9, W9, W0)
        p.ldr(W10, X21, RULE_OFF_MASK); p.orr(W10, W10, W9); p.str(W10, X21, RULE_OFF_MASK)
        p.ret()

    # ==================================================================
    # _css_store_var(name=X0, nlen=X1, val=X2, vlen=X3)
    # ==================================================================
    with p.func("_css_store_var"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.cmp_imm(X20, 3); p.blo(".dn"); p.cmp_imm(X20, 46); p.bhi(".dn"); p.cbz(X22, ".dn")
        p.cmp_imm(X22, 7); p.bne(".find")
        p.mov(X0, X21); p.adr(X1, s_initial); p.mov_imm(X2, 7); p.bl("memcasecmp"); p.cbz(X0, ".dn")
        p.label(".find")
        p.ldr(X23, STATE, ST_PTR_CSS_VARS); p.ldr(X24, STATE, ST_CSS_VAR_CNT); p.mov_imm(X25, 0)
        p.label(".fl")
        p.cmp(X25, X24); p.bhs(".alloc")
        p.add(X0, X23, X25, "lsl", 7); p.bl("strlen"); p.cmp(X0, X20); p.bne(".fn")
        p.add(X0, X23, X25, "lsl", 7); p.mov(X1, X19); p.mov(X2, X20); p.bl("memcasecmp"); p.cbz(X0, ".st")
        p.label(".fn")
        p.add_imm(X25, X25, 1); p.b(".fl")
        p.label(".alloc")
        p.mov_imm(X0, CAP_CSS_VARS); p.cmp(X24, X0); p.bhs(".dn")
        p.mov(X25, X24); p.add_imm(X0, X24, 1); p.str(X0, STATE, ST_CSS_VAR_CNT)
        p.label(".st")
        p.add(X23, X23, X25, "lsl", 7)
        p.mov(X0, X23); p.mov(X1, X19); p.mov(X2, X20); p.bl("memcpy"); p.strb_reg(WZR, X23, X20)
        p.cmp_imm(X22, 78); p.mov_imm(X0, 78); p.csel(X22, X0, X22, "hi")
        p.add_imm(X0, X23, CVAR_OFF_VAL); p.mov(X1, X21); p.mov(X2, X22); p.bl("memcpy")
        p.add_imm(X0, X23, CVAR_OFF_VAL); p.strb_reg(WZR, X0, X22)
        p.label(".dn")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # css_resolve_var(ptr=X0, len=X1) -> X0: ptr, X1: len
    # ==================================================================
    with p.func("css_resolve_var"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=16)
        p.mov(X19, X0); p.mov(X20, X1); p.mov_imm(X25, 3)
        p.label(".hop")
        p.label(".lt")
        p.cbz(X20, ".ret"); p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord(" ")); p.bhi(".cv")
        p.add_imm(X19, X19, 1); p.sub_imm(X20, X20, 1); p.b(".lt")
        p.label(".cv")
        p.cbz(X25, ".ret"); p.cmp_imm(X20, 7); p.blo(".ret")
        p.mov(X0, X19); p.adr(X1, s_var_pfx); p.mov_imm(X2, 4); p.bl("memcasecmp"); p.cbnz(X0, ".ret")
        p.add_imm(X0, X19, 4); p.add(X1, X19, X20); p.bl("_css_split_arg")
        p.mov(X21, X0); p.mov(X22, X1); p.mov(X23, X2); p.cbz(X22, ".ret")
        p.ldr(X24, STATE, ST_PTR_CSS_VARS); p.ldr(X9, STATE, ST_CSS_VAR_CNT)
        p.str(X9, SP, 0); p.str(XZR, SP, 8)
        p.label(".ll")
        p.ldr(X9, SP, 8); p.ldr(X10, SP, 0); p.cmp(X9, X10); p.bhs(".miss")
        p.add(X0, X24, X9, "lsl", 7); p.bl("strlen"); p.cmp(X0, X22); p.bne(".ln")
        p.ldr(X9, SP, 8); p.add(X0, X24, X9, "lsl", 7); p.mov(X1, X21); p.mov(X2, X22); p.bl("memcasecmp")
        p.cbnz(X0, ".ln")
        p.ldr(X9, SP, 8); p.add(X19, X24, X9, "lsl", 7); p.add_imm(X19, X19, CVAR_OFF_VAL)
        p.mov(X0, X19); p.bl("strlen"); p.mov(X20, X0); p.sub_imm(X25, X25, 1); p.b(".hop")
        p.label(".ln")
        p.ldr(X9, SP, 8); p.add_imm(X9, X9, 1); p.str(X9, SP, 8); p.b(".ll")
        p.label(".miss")
        p.add(X1, X19, X20); p.cmp(X23, X1); p.bhs(".ret")
        p.sub_imm(X2, X23, 1); p.ldrb(W0, X2, 0); p.cmp_imm(W0, ord(",")); p.bne(".ret")
        p.mov(X0, X23); p.bl("_css_split_arg"); p.cbz(X1, ".ret")
        p.mov(X19, X0); p.mov(X20, X1); p.sub_imm(X25, X25, 1); p.b(".hop")
        p.label(".ret")
        p.mov(X0, X19); p.mov(X1, X20)
        p.epilogue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=16)

    # ==================================================================
    # parse_css_color(ptr=X0, len=X1) -> X0: color, X1: ok
    # ==================================================================
    with p.func("parse_css_color"):
        p.prologue([X19, X20, X21, X22, X23])
        p.bl("css_resolve_var"); p.mov(X19, X0); p.mov(X20, X1); p.cbz(X20, ".fail")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("0")); p.bne(".chk_h")
        p.mov_imm(X0, COLOR_NONE); p.mov_imm(X1, 1); p.b(".dn")

        p.label(".chk_h")
        p.cmp_imm(W0, ord("#")); p.bne(".chk_fn")
        p.add_imm(X0, X19, 1); p.sub_imm(X1, X20, 1); p.bl("parse_hex_u64")
        p.cmp_imm(X1, 6); p.bne(".h8")
        p.and_imm(X0, X0, 0xFFFFFF); p.mov_imm(X1, 1); p.b(".dn")
        p.label(".h8")
        p.cmp_imm(X1, 8); p.bne(".h4")
        p.and_imm(X2, X0, 0xFF); p.cmp_imm(X2, 0x30); p.blo(".rn")
        p.lsr_imm(X0, X0, 8); p.and_imm(X0, X0, 0xFFFFFF); p.mov_imm(X1, 1); p.b(".dn")
        p.label(".h4")
        p.cmp_imm(X1, 4); p.bne(".h3")
        p.and_imm(X2, X0, 0xF); p.cmp_imm(X2, 3); p.blo(".rn"); p.lsr_imm(X0, X0, 4); p.b(".e3")
        p.label(".h3")
        p.cmp_imm(X1, 3); p.bne(".fail")
        p.label(".e3")
        p.ubfx(X2, X0, 8, 4); p.ubfx(X3, X0, 4, 4); p.and_imm(X4, X0, 0xF)
        p.orr(X2, X2, X2, "lsl", 4); p.orr(X3, X3, X3, "lsl", 4); p.orr(X4, X4, X4, "lsl", 4)
        p.lsl_imm(X0, X2, 16); p.orr(X0, X0, X3, "lsl", 8); p.orr(X0, X0, X4)
        p.mov_imm(X1, 1); p.b(".dn")
        p.label(".rn")
        p.mov_imm(X0, COLOR_NONE); p.mov_imm(X1, 1); p.b(".dn")

        p.label(".chk_fn")
        p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_ldark_pfx); p.mov_imm(X3, 11); p.bl("_css_pfx")
        p.cbnz(X0, ".chk_cm")
        p.add_imm(X0, X19, 11); p.add(X1, X19, X20); p.bl("_css_split_arg")
        p.mov(X0, X2); p.add(X1, X19, X20); p.bl("_css_split_arg")
        p.cbz(X1, ".fail"); p.bl("parse_css_color"); p.b(".dn")

        p.label(".chk_cm")
        p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_cmix_pfx); p.mov_imm(X3, 10); p.bl("_css_pfx"); p.cbz(X0, ".sic")
        p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_lgrad_pfx); p.mov_imm(X3, 16); p.bl("_css_pfx"); p.cbnz(X0, ".chk_rgb")
        p.label(".sic")
        p.add_imm(X21, X19, 10); p.add(X22, X19, X20)
        p.label(".sicl")
        p.cmp(X21, X22); p.bhs(".fail"); p.ldrb(W0, X21, 0)
        p.cmp_imm(W0, ord("#")); p.beq(".sict")
        p.mov(X0, X21); p.sub(X1, X22, X21); p.adr(X2, s_var_pfx); p.mov_imm(X3, 4); p.bl("_css_pfx"); p.cbz(X0, ".sict")
        p.add_imm(X21, X21, 1); p.b(".sicl")
        p.label(".sict")
        p.mov(X0, X21); p.sub(X1, X22, X21); p.bl("parse_css_color"); p.cbnz(X1, ".dn")
        p.add_imm(X21, X21, 1); p.b(".sicl")

        p.label(".chk_rgb")
        p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_rgb_pfx); p.mov_imm(X3, 3); p.bl("_css_pfx"); p.cbnz(X0, ".chk_nm")
        p.cmp_imm(X20, 6); p.blo(".chk_nm")
        p.ldrb(W0, X19, 3); p.cmp_imm(W0, ord("(")); p.beq(".rgbg")
        p.orr_imm(W0, W0, 0x20); p.cmp_imm(W0, ord("a")); p.bne(".chk_nm")
        p.add_imm(X19, X19, 1); p.sub_imm(X20, X20, 1)
        p.label(".rgbg")
        p.add_imm(X19, X19, 4); p.sub_imm(X20, X20, 4); p.mov_imm(X21, 0); p.mov_imm(X22, 3)
        p.label(".rgbc")
        p.cbz(X20, ".fail"); p.ldrb(W0, X19, 0)
        p.sub_imm(W1, W0, ord("0")); p.cmp_imm(W1, 9); p.bls(".rgbn")
        p.add_imm(X19, X19, 1); p.sub_imm(X20, X20, 1); p.b(".rgbc")
        p.label(".rgbn")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("atoi_u64"); p.cbz(X1, ".fail")
        p.cmp_imm(X0, 255); p.mov_imm(X2, 255); p.csel(X0, X2, X0, "hi")
        p.lsl_imm(X21, X21, 8); p.orr(X21, X21, X0)
        p.add(X19, X19, X1); p.sub(X20, X20, X1)
        p.subs_imm(X22, X22, 1); p.bne(".rgbc")
        p.mov(X0, X21); p.mov_imm(X1, 1); p.b(".dn")

        p.label(".chk_nm")
        p.mov_imm(X21, 0)
        p.label(".nwl")
        p.cmp(X21, X20); p.bhs(".nwd")
        p.ldrb_reg(W0, X19, X21); p.orr_imm(W1, W0, 0x20); p.sub_imm(W1, W1, ord("a"))
        p.cmp_imm(W1, 25); p.bhi(".nwd"); p.add_imm(X21, X21, 1); p.b(".nwl")
        p.label(".nwd")
        p.cbz(X21, ".fail"); p.adr(X22, lbl_color_tbl)
        p.label(".ncl")
        p.ldrb(W23, X22, 0); p.cbz(W23, ".fail"); p.cmp(X21, X23); p.bne(".ncn")
        p.mov(X0, X19); p.add_imm(X1, X22, 5); p.mov(X2, X23); p.bl("memcasecmp"); p.cbnz(X0, ".ncn")
        p.add_imm(X1, X22, 1); p.ldr(W0, X1, 0); p.mov_imm(X1, 1); p.b(".dn")
        p.label(".ncn")
        p.add(X22, X22, X23); p.add_imm(X22, X22, 5); p.b(".ncl")

        p.label(".fail")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0)
        p.label(".dn")
        p.epilogue([X19, X20, X21, X22, X23])

    # ==================================================================
    # parse_css_len(ptr=X0, len=X1) -> X0: px (or val|LEN_CH_TAG), X1: ok, X2: is_pct
    # ==================================================================
    with p.func("parse_css_len"):
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=16)
        p.bl("css_resolve_var"); p.mov(X19, X0); p.mov(X20, X1)
        p.cbz(X20, ".fail")

        # Math functions: clamp(0), min(1), max(2), calc(3)
        p.mov_imm(X24, 0); p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_clamp_pfx); p.mov_imm(X3, 6); p.bl("_css_pfx"); p.cbz(X0, ".fn_args")
        p.mov_imm(X24, 1); p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_min_pfx);   p.mov_imm(X3, 4); p.bl("_css_pfx"); p.cbz(X0, ".fn_args")
        p.mov_imm(X24, 2); p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_max_pfx);   p.mov_imm(X3, 4); p.bl("_css_pfx"); p.cbz(X0, ".fn_args")
        p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, s_calc_pfx); p.mov_imm(X3, 5); p.bl("_css_pfx"); p.cbnz(X0, ".pnum")

        # calc(lhs [+/- rhs])
        p.add_imm(X0, X19, 5); p.add(X22, X19, X20); p.mov(X1, X22); p.bl("_css_next_tok")
        p.cbz(X0, ".fail"); p.mov(X23, X2); p.bl("parse_css_len"); p.cbz(X1, ".fail"); p.mov(X21, X0)
        p.mov(X0, X23); p.mov(X1, X22); p.bl("_css_next_tok"); p.cbz(X0, ".ret21")
        p.ldrb(W9, X0, 0); p.str(X9, SP, 0)
        p.mov(X0, X2); p.mov(X1, X22); p.bl("_css_next_tok"); p.cbz(X0, ".ret21")
        p.bl("parse_css_len"); p.cbz(X1, ".ret21")
        p.ldr(X9, SP, 0); p.cmp_imm(W9, ord("+")); p.bne(".cs")
        p.add(X21, X21, X0); p.b(".ret21")
        p.label(".cs")
        p.cmp_imm(W9, ord("-")); p.bne(".ret21")
        p.subs(X21, X21, X0); p.csel(X21, XZR, X21, "lt")
        p.label(".ret21")
        p.mov(X0, X21); p.mov_imm(X1, 1); p.mov_imm(X2, 0); p.b(".dn")

        # Unified clamp(a,b,c) / min(a,b) / max(a,b)
        p.label(".fn_args")
        p.mov_imm(X0, 4); p.mov_imm(X1, 6); p.cbz(X24, ".fa6"); p.mov(X1, X0)
        p.label(".fa6")
        p.add(X0, X19, X1); p.add(X23, X19, X20); p.mov(X1, X23)
        p.bl("_css_split_arg"); p.mov(X22, X2); p.bl("parse_css_len"); p.cbz(X1, ".fail"); p.mov(X21, X0)
        p.mov(X0, X22); p.mov(X1, X23); p.bl("_css_split_arg"); p.mov(X22, X2)
        p.bl("parse_css_len"); p.cbz(X1, ".fail")
        p.cbnz(X24, ".mm_op")
        p.str(X0, SP, 0)               # pref
        p.mov(X0, X22); p.mov(X1, X23); p.bl("_css_split_arg"); p.bl("parse_css_len"); p.cbz(X1, ".fail")
        p.ldr(X1, SP, 0); p.cmp(X1, X0); p.csel(X1, X0, X1, "hi")
        p.cmp(X1, X21); p.csel(X21, X21, X1, "lo"); p.b(".ret21")
        p.label(".mm_op")
        p.cmp_imm(X24, 1); p.bne(".mm_mx")
        p.cmp(X21, X0); p.csel(X21, X21, X0, "lo"); p.b(".ret21")
        p.label(".mm_mx")
        p.cmp(X21, X0); p.csel(X21, X21, X0, "hi"); p.b(".ret21")

        # Number + optional .dd + unit
        p.label(".pnum")
        p.mov_imm(X21, 0); p.mov_imm(X22, 0); p.mov_imm(X23, 0)
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord(".")); p.beq(".frac")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("atoi_u64"); p.cbz(X1, ".fail")
        p.mov(X21, X0); p.mov_imm(X23, 1); p.add(X19, X19, X1); p.sub(X20, X20, X1)
        p.label(".frac")
        p.cbz(X20, ".unit"); p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord(".")); p.bne(".unit")
        p.add_imm(X19, X19, 1); p.sub_imm(X20, X20, 1)
        p.mov_imm(X9, 10)
        p.label(".flp")
        p.cbz(X20, ".unit"); p.ldrb(W0, X19, 0); p.sub_imm(W1, W0, ord("0")); p.cmp_imm(W1, 9); p.bhi(".unit")
        p.mov_imm(X23, 1); p.cbz(X9, ".fsk")
        p.madd(X22, X1, X9, X22)
        p.cmp_imm(X9, 10); p.mov_imm(X2, 1); p.csel(X9, X2, XZR, "eq")
        p.label(".fsk")
        p.add_imm(X19, X19, 1); p.sub_imm(X20, X20, 1); p.b(".flp")

        p.label(".unit")
        p.cbz(X23, ".fail"); p.mov_imm(X2, 100); p.madd(X21, X21, X2, X22)
        p.cbz(X20, ".upx"); p.ldrb(W0, X19, 0); p.orr_imm(W0, W0, 0x20)
        p.cmp_imm(W0, ord("e")); p.beq(".uem"); p.cmp_imm(W0, ord("r")); p.beq(".uem")
        p.cmp_imm(W0, ord("%")); p.beq(".upct"); p.cmp_imm(W0, ord("c")); p.beq(".uch")
        p.cmp_imm(W0, ord("v")); p.beq(".uv")
        p.cmp_imm(X20, 3); p.blo(".upx"); p.ldrb(W1, X19, 1); p.orr_imm(W1, W1, 0x20)
        p.cmp_imm(W1, ord("v")); p.bne(".upx"); p.add_imm(X19, X19, 1); p.sub_imm(X20, X20, 1)
        p.label(".uv")
        p.cmp_imm(X20, 2); p.blo(".upx"); p.ldrb(W1, X19, 1); p.orr_imm(W1, W1, 0x20)
        p.ldr(X2, STATE, ST_WIN_W); p.cmp_imm(W1, ord("w")); p.beq(".uvc")
        p.cmp_imm(W1, ord("h")); p.bne(".upx")
        p.ldr(X2, STATE, ST_WIN_H); p.sub_imm(X2, X2, CHROME_TOP_H + CHROME_BOT_H)
        p.label(".uvc")
        p.mul(X0, X21, X2); p.mov_imm(X2, 10000); p.udiv(X0, X0, X2); p.b(".rok")
        p.label(".uem")
        p.lsl_imm(X0, X21, 4); p.add_imm(X0, X0, 50); p.mov_imm(X2, 100); p.udiv(X0, X0, X2); p.b(".rok")
        p.label(".uch")
        p.mov_imm(X2, 100); p.udiv(X0, X21, X2); p.orr_imm(X0, X0, LEN_CH_TAG); p.b(".rok")
        p.label(".upct")
        p.mov_imm(X2, 100); p.udiv(X0, X21, X2); p.mov_imm(X1, 1); p.mov_imm(X2, 1); p.b(".dn")
        p.label(".upx")
        p.add_imm(X0, X21, 50); p.mov_imm(X2, 100); p.udiv(X0, X0, X2)
        p.label(".rok")
        p.mov_imm(X1, 1); p.mov_imm(X2, 0); p.b(".dn")
        p.label(".fail")
        p.mov_imm(X0, 0); p.mov_imm(X1, 0); p.mov_imm(X2, 0)
        p.label(".dn")
        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=16)

    # ==================================================================
    # _css_parse_auto_len(ptr=X0, len=X1) -> X0: px or 0xFFFF(auto), X1: ok
    # ==================================================================
    with p.func("_css_parse_auto_len"):
        p.prologue([X19, X20])
        p.mov(X19, X0); p.mov(X20, X1)
        p.cmp_imm(X20, 4); p.bne(".ln")
        p.adr(X1, s_auto); p.mov_imm(X2, 4); p.bl("memcasecmp")
        p.cbnz(X0, ".ln")
        p.mov_imm(X0, 0xFFFF); p.mov_imm(X1, 1); p.b(".dn")
        p.label(".ln")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("parse_css_len")
        p.label(".dn")
        p.epilogue([X19, X20])

    # ==================================================================
    # css_apply_decl_block(ptr=X0, len=X1, rule_out=X2, allow_vars=X3)
    # ==================================================================
    with p.func("css_apply_decl_block"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26], stack_bytes=32)
        p.mov(X19, X0); p.add(X20, X0, X1); p.mov(X21, X2); p.mov(X26, X3)

        p.label(".dl")
        p.cmp(X19, X20); p.bhs(".dn")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" ")); p.bls(".sa"); p.cmp_imm(W0, ord(";")); p.bne(".gp")
        p.label(".sa")
        p.add_imm(X19, X19, 1); p.b(".dl")

        p.label(".gp")
        p.cmp_imm(W0, ord("/")); p.bne(".sc")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".sc")
        p.ldrb(W1, X19, 1); p.cmp_imm(W1, ord("*")); p.bne(".sc"); p.add_imm(X19, X19, 2)
        p.label(".cm")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".dn")
        p.ldrb(W0, X19, 0); p.ldrb(W1, X19, 1); p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("*")); p.bne(".cm"); p.cmp_imm(W1, ord("/")); p.bne(".cm")
        p.add_imm(X19, X19, 1); p.b(".dl")

        p.label(".sc")
        p.mov(X22, X19)
        p.label(".scl")
        p.cmp(X19, X20); p.bhs(".dn"); p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(":")); p.beq(".gc"); p.cmp_imm(W0, ord(";")); p.beq(".sa")
        p.add_imm(X19, X19, 1); p.b(".scl")
        p.label(".gc")
        p.sub(X23, X19, X22)
        p.label(".pt")
        p.cbz(X23, ".sa"); p.sub_imm(X1, X23, 1); p.ldrb_reg(W0, X22, X1)
        p.cmp_imm(W0, ord(" ")); p.bhi(".sv"); p.sub_imm(X23, X23, 1); p.b(".pt")

        p.label(".sv")
        p.add_imm(X19, X19, 1)
        p.label(".vl")
        p.cmp(X19, X20); p.bhs(".dn"); p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" ")); p.bhi(".vs"); p.add_imm(X19, X19, 1); p.b(".vl")
        p.label(".vs")
        p.mov(X24, X19)
        p.label(".ve")
        p.cmp(X19, X20); p.bhs(".vg"); p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord(";")); p.beq(".vg")
        p.add_imm(X19, X19, 1); p.b(".ve")
        p.label(".vg")
        p.sub(X25, X19, X24)
        p.label(".vr")
        p.cbz(X25, ".dl"); p.sub_imm(X1, X25, 1); p.ldrb_reg(W0, X24, X1)
        p.cmp_imm(W0, ord(" ")); p.bhi(".ci"); p.sub_imm(X25, X25, 1); p.b(".vr")
        p.label(".ci")
        p.cmp_imm(X25, 11); p.blo(".cv"); p.sub_imm(X1, X25, 10); p.ldrb_reg(W0, X24, X1)
        p.cmp_imm(W0, ord("!")); p.bne(".cv"); p.mov(X25, X1); p.b(".vr")

        p.label(".cv")
        p.cmp_imm(X23, 3); p.blo(".cr")
        p.ldrb(W0, X22, 0); p.cmp_imm(W0, ord("-")); p.bne(".cr")
        p.ldrb(W0, X22, 1); p.cmp_imm(W0, ord("-")); p.bne(".cr")
        p.cbz(X26, ".dl")
        p.mov(X0, X22); p.mov(X1, X23); p.mov(X2, X24); p.mov(X3, X25); p.bl("_css_store_var"); p.b(".dl")

        p.label(".cr")
        p.cbz(X21, ".dl")
        p.adr(X9, lbl_css_prop_tbl)
        p.label(".pl")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".dl"); p.cmp(X23, X10); p.bne(".pn")
        p.str(X9, SP, 0); p.str(X10, SP, 8)
        p.mov(X0, X22); p.add_imm(X1, X9, 3); p.mov(X2, X10); p.bl("memcasecmp")
        p.ldr(X9, SP, 0); p.ldr(X10, SP, 8); p.cbnz(X0, ".pn")
        p.ldrb(W11, X9, 1); p.ldrb(W23, X9, 2)
        p.cbz(W11, ".k_col")
        p.cmp_imm(W11, 1);  p.beq(".k_len")
        p.cmp_imm(W11, 2);  p.beq(".k_enum")
        p.cmp_imm(W11, 3);  p.beq(".k_fw")
        p.cmp_imm(W11, 4);  p.beq(".k_mar")
        p.cmp_imm(W11, 5);  p.beq(".k_pad")
        p.cmp_imm(W11, 6);  p.beq(".k_bd")
        p.cmp_imm(W11, 7);  p.beq(".k_bdt")
        p.cmp_imm(W11, 8);  p.beq(".k_bdb")
        p.cmp_imm(W11, 9);  p.beq(".k_rad")
        p.cmp_imm(W11, 10); p.beq(".k_minl")
        p.cmp_imm(W11, 11); p.beq(".k_2len")
        p.b(".k_gcol")
        p.label(".pn")
        p.add(X9, X9, X10); p.add_imm(X9, X9, 3); p.b(".pl")

        # 0: color
        p.label(".k_col")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_color")
        p.label(".st_ok")
        p.cbz(X1, ".dl"); p.mov(W1, W0); p.mov(W0, W23); p.bl("_css_set_prop"); p.b(".dl")

        # 1: simple length (px / em / rem / vw / vh / ch; % only for font-size!)
        p.label(".k_len")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len"); p.cbz(X1, ".dl")
        p.cbz(X2, ".st_ok"); p.cmp_imm(W23, 2); p.bne(".dl")
        p.lsl_imm(X0, X0, 4); p.mov_imm(X2, 100); p.udiv(X0, X0, X2); p.b(".st_ok")

        # 2: table-driven enum lookup for ALL 10 keyword properties!
        p.label(".k_enum")
        p.adr(X9, lbl_enum_tbl)
        p.label(".el")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".dl")
        p.ldrb(W11, X9, 2)             # kw len
        p.cmp(W10, W23); p.bne(".en"); p.cmp(X25, X11); p.bne(".en")
        p.str(X9, SP, 0); p.str(X11, SP, 8)
        p.mov(X0, X24); p.add_imm(X1, X9, 3); p.mov(X2, X11); p.bl("memcasecmp")
        p.ldr(X9, SP, 0); p.ldr(X11, SP, 8); p.cbnz(X0, ".en")
        p.ldrb(W1, X9, 1); p.mov(W0, W23); p.bl("_css_set_prop"); p.b(".dl")
        p.label(".en")
        p.add(X9, X9, X11); p.add_imm(X9, X9, 3); p.b(".el")

        # 3: font-weight
        p.label(".k_fw")
        p.cmp_imm(X25, 4); p.blo(".fwn")
        p.mov(X0, X24); p.adr(X1, s_bold); p.mov_imm(X2, 4); p.bl("memcasecmp")
        p.cbnz(X0, ".fwn"); p.mov_imm(W0, 1); p.mov_imm(X1, 1); p.b(".st_ok")
        p.label(".fwn")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("atoi_u64"); p.cbz(X1, ".dl")
        p.cmp_imm(X0, 600); p.cset(W0, "hs"); p.mov_imm(X1, 1); p.b(".st_ok")

        # 4: margin (1 or 2 tokens with auto support)
        p.label(".k_mar")
        p.add(X25, X24, X25); p.mov(X0, X24); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.str(X2, SP, 0); p.bl("_css_parse_auto_len"); p.cbz(X1, ".dl")
        p.mov(W1, W0); p.mov_imm(W2, 0xFFFF); p.cmp(W1, W2); p.bne(".m1v")
        p.mov_imm(W0, 4); p.bl("_css_set_prop"); p.b(".dl")
        p.label(".m1v")
        p.mov_imm(W0, 3); p.bl("_css_set_prop"); p.mov_imm(W0, 13); p.bl("_css_set_prop")
        p.mov_imm(W0, 4); p.bl("_css_set_prop")
        p.ldr(X0, SP, 0); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.bl("_css_parse_auto_len"); p.cbz(X1, ".dl")
        p.mov(W1, W0); p.mov_imm(W0, 4); p.bl("_css_set_prop"); p.b(".dl")

        # 10: margin-inline
        p.label(".k_minl")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("_css_parse_auto_len"); p.b(".st_ok")

        # 5: padding (1 or 2 tokens -> pad_y, pad_x)
        p.label(".k_pad")
        p.add(X25, X24, X25); p.mov(X0, X24); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.str(X2, SP, 0); p.bl("parse_css_len"); p.cbz(X1, ".dl")
        p.mov(W1, W0); p.mov_imm(W0, 5); p.bl("_css_set_prop"); p.mov_imm(W0, 6); p.bl("_css_set_prop")
        p.ldr(X0, SP, 0); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.bl("parse_css_len"); p.cbz(X1, ".dl")
        p.mov(W1, W0); p.mov_imm(W0, 6); p.bl("_css_set_prop"); p.b(".dl")

        # 11: 1-or-2 token length: bit=3 (margin-block), bit=5 (padding-block), bit=17 (gap)
        p.label(".k_2len")
        p.add(X25, X24, X25); p.mov(X0, X24); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.str(X2, SP, 0); p.bl("parse_css_len"); p.cbz(X1, ".dl")
        p.mov(W1, W0); p.mov(W0, W23); p.bl("_css_set_prop")
        p.cmp_imm(W23, 5); p.beq(".dl")
        p.cmp_imm(W23, 3); p.bne(".g2")
        p.mov_imm(W0, 13); p.bl("_css_set_prop")
        p.label(".g2")
        p.ldr(X0, SP, 0); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.bl("parse_css_len"); p.cbz(X1, ".dl")
        p.mov(W1, W0); p.mov_imm(W0, 13); p.cmp_imm(W23, 3); p.csel(W0, W0, W23, "eq")
        p.bl("_css_set_prop"); p.b(".dl")

        # 6/7/8: border / border-top / border-bottom
        p.label(".k_bd")
        p.mov_imm(X9, 0xF00); p.b(".bdc")
        p.label(".k_bdt")
        p.mov_imm(X9, 0x100); p.b(".bdc")
        p.label(".k_bdb")
        p.mov_imm(X9, 0x200)
        p.label(".bdc")
        p.str(X9, SP, 16); p.add(X25, X24, X25)
        p.mov(X0, X24); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.str(X2, SP, 0); p.bl("parse_css_len"); p.cbz(X1, ".dl")
        p.and_imm(W1, W0, 0xFF); p.ldr(X9, SP, 16); p.orr(W1, W1, W9)
        p.mov_imm(W0, 7); p.bl("_css_set_prop")
        p.label(".bdt")
        p.ldr(X0, SP, 0); p.mov(X1, X25); p.bl("_css_next_tok"); p.cbz(X0, ".dl")
        p.str(X2, SP, 0); p.bl("parse_css_color"); p.cbz(X1, ".bdt")
        p.mov(W1, W0); p.mov_imm(W0, 12); p.bl("_css_set_prop"); p.b(".dl")

        # 9: border-radius
        p.label(".k_rad")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len"); p.cbz(X1, ".dl")
        p.cbz(X2, ".st_ok"); p.orr_imm(W0, W0, LEN_PCT_TAG); p.b(".st_ok")

        # 12: grid-template-columns
        p.label(".k_gcol")
        p.mov(X0, X24); p.mov(X1, X25); p.adr(X2, s_repeat); p.mov_imm(X3, 7); p.bl("_css_find_ci")
        p.cbz(X0, ".gct")
        p.add_imm(X0, X0, 7); p.mov_imm(X1, 4); p.bl("atoi_u64"); p.cbz(X1, ".dl"); p.b(".gcc")
        p.label(".gct")
        p.add(X25, X24, X25); p.mov_imm(X9, 0); p.mov(X0, X24)
        p.label(".gcl")
        p.str(X9, SP, 0); p.mov(X1, X25); p.bl("_css_next_tok"); p.ldr(X9, SP, 0)
        p.cbz(X0, ".gcd"); p.add_imm(X9, X9, 1); p.mov(X0, X2); p.b(".gcl")
        p.label(".gcd")
        p.mov(X0, X9)
        p.label(".gcc")
        p.cmp_imm(X0, 2); p.blo(".dl"); p.cmp_imm(X0, 4); p.mov_imm(X1, 4); p.csel(X0, X1, X0, "hi")
        p.mov_imm(X1, 1); p.b(".st_ok")

        p.label(".dn")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26], stack_bytes=32)

    # ==================================================================
    # css_parse_stylesheet(ptr=X0, len=X1)
    # ==================================================================
    with p.func("css_parse_stylesheet"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=144)
        p.mov(X19, X0); p.add(X20, X0, X1)

        p.label(".rl")
        p.cmp(X19, X20); p.bhs(".dn")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord(" ")); p.bls(".wi")
        p.cmp_imm(W0, ord("/")); p.bne(".ca")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".dn")
        p.ldrb(W1, X19, 1); p.cmp_imm(W1, ord("*")); p.bne(".ca"); p.add_imm(X19, X19, 2)
        p.label(".cm")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".dn")
        p.ldrb(W0, X19, 0); p.ldrb(W1, X19, 1); p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("*")); p.bne(".cm"); p.cmp_imm(W1, ord("/")); p.bne(".cm")
        p.label(".wi")
        p.add_imm(X19, X19, 1); p.b(".rl")

        # @-rules: @layer, table-driven @media, or skip
        p.label(".ca")
        p.cmp_imm(W0, ord("@")); p.bne(".rs")
        p.mov(X21, X19)
        p.label(".ah")
        p.cmp(X19, X20); p.bhs(".dn"); p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, ord(";")); p.beq(".rl"); p.cmp_imm(W0, ord("{")); p.bne(".ah")
        p.sub(X22, X19, X21); p.sub_imm(X22, X22, 1); p.mov(X23, X19); p.mov_imm(X1, 1)
        p.label(".ab")
        p.cmp(X19, X20); p.bhs(".dn"); p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, ord("{")); p.bne(".ac"); p.add_imm(X1, X1, 1); p.b(".ab")
        p.label(".ac")
        p.cmp_imm(W0, ord("}")); p.bne(".ab"); p.sub_imm(X1, X1, 1); p.cbnz(X1, ".ab")
        p.sub(X24, X19, X23); p.sub_imm(X24, X24, 1)

        p.cmp_imm(X22, 6); p.blo(".rl")
        p.mov(X0, X21); p.adr(X1, s_layer); p.mov_imm(X2, 6); p.bl("memcasecmp"); p.cbnz(X0, ".cm2")
        p.mov(X0, X21); p.mov(X1, X22); p.adr(X2, s_props_kw); p.mov_imm(X3, 10); p.bl("_css_find_ci")
        p.cbnz(X0, ".rl"); p.b(".at_rec")

        p.label(".cm2")
        p.mov(X0, X21); p.adr(X1, s_media); p.mov_imm(X2, 6); p.bl("memcasecmp"); p.cbnz(X0, ".rl")
        # Strip whitespace from @media query into SP[0..119] so `(width >= 900px)` == `(width>=900px)`!
        p.mov_imm(X9, 0); p.mov_imm(X10, 0)
        p.label(".mc_cp")
        p.cmp(X9, X22); p.bhs(".mc_cd")
        p.ldrb_reg(W0, X21, X9); p.add_imm(X9, X9, 1)
        p.cmp_imm(W0, ord(" ")); p.bls(".mc_cp")
        p.cmp_imm(X10, 118); p.bhs(".mc_cp")
        p.strb_reg(W0, SP, X10); p.add_imm(X10, X10, 1); p.b(".mc_cp")
        p.label(".mc_cd")
        p.mov(X21, SP); p.mov(X22, X10)
        # Table-driven @media evaluator!
        p.adr(X25, lbl_media_tbl)
        p.label(".ml")
        p.ldrb(W26, X25, 0); p.ldrb(W27, X25, 1); p.cbz(W27, ".rl")
        p.mov(X0, X21); p.mov(X1, X22); p.add_imm(X2, X25, 2); p.mov(X3, X27); p.bl("_css_find_ci")
        p.cbz(X0, ".mn")
        p.cbz(W26, ".rl")              # mode 0: reject
        p.cmp_imm(W26, 4); p.beq(".at_rec")  # mode 4: accept
        p.add(X0, X0, X27)
        p.ldrb(W1, X0, 0); p.cmp_imm(W1, ord(":")); p.bne(".msp"); p.add_imm(X0, X0, 1)
        p.label(".msp")
        p.mov_imm(X1, 12); p.bl("parse_css_len"); p.cbz(X1, ".rl")
        p.ldr(X2, STATE, ST_WIN_W)
        p.cmp_imm(W26, 3); p.bne(".mc1"); p.ldr(X2, STATE, ST_WIN_H)
        p.label(".mc1")
        p.cmp_imm(W26, 1); p.bne(".mcle")
        p.cmp(X2, X0); p.bhs(".at_rec"); p.b(".rl")
        p.label(".mcle")
        p.cmp(X2, X0); p.bls(".at_rec"); p.b(".rl")
        p.label(".mn")
        p.add(X25, X25, X27); p.add_imm(X25, X25, 2); p.b(".ml")

        p.label(".at_rec")
        p.mov(X0, X23); p.mov(X1, X24); p.bl("css_parse_stylesheet"); p.b(".rl")

        # Normal rule
        p.label(".rs")
        p.mov(X21, X19)
        p.label(".ss")
        p.cmp(X19, X20); p.bhs(".dn"); p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("{")); p.beq(".gob"); p.cmp_imm(W0, ord("}")); p.beq(".wi")
        p.add_imm(X19, X19, 1); p.b(".ss")
        p.label(".gob")
        p.mov(X22, X19); p.add_imm(X19, X19, 1); p.mov(X23, X19); p.mov_imm(X1, 1)
        p.label(".bs")
        p.cmp(X19, X20); p.bhs(".gcb"); p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("{")); p.bne(".bc"); p.add_imm(X1, X1, 1); p.add_imm(X19, X19, 1); p.b(".bs")
        p.label(".bc")
        p.cmp_imm(W0, ord("}")); p.bne(".bi"); p.sub_imm(X1, X1, 1); p.cbz(X1, ".gcb")
        p.label(".bi")
        p.add_imm(X19, X19, 1); p.b(".bs")
        p.label(".gcb")
        p.sub(X24, X19, X23); p.cmp(X19, X20); p.bhs(".es"); p.add_imm(X19, X19, 1)

        p.label(".es")
        p.mov(X25, X21)
        p.label(".cl")
        p.cmp(X25, X22); p.bhs(".rl")
        p.mov(X0, X25); p.mov(X1, X22); p.bl("_css_split_arg")
        p.mov(X26, X0); p.mov(X27, X1); p.mov(X25, X2); p.cbz(X27, ".cl")

        for rkw, rn in ((s_root, 5), (s_host, 5), (s_html, 4)):
            nl = p.fresh("nr")
            p.cmp_imm(X27, rn); p.bne(nl)
            p.mov(X0, X26); p.adr(X1, rkw); p.mov_imm(X2, rn); p.bl("memcasecmp"); p.cbnz(X0, nl)
            p.mov(X0, X23); p.mov(X1, X24); p.mov_imm(X2, 0); p.mov_imm(X3, 1); p.bl("css_apply_decl_block")
            if rn == 5:
                p.b(".cl")
            p.label(nl)

        # Normalize selector into SP[0..119]
        p.mov(X9, X26); p.add(X10, X26, X27); p.mov_imm(X12, 0); p.mov_imm(X13, 0); p.mov_imm(X14, 0)
        p.label(".nl")
        p.cmp(X9, X10); p.bhs(".nd"); p.ldrb(W0, X9, 0)
        p.cmp_imm(W0, ord("*")); p.beq(".cl")
        p.cmp_imm(W0, ord(":")); p.bne(".nch")
        p.stp(X9, X10, SP, 120); p.str(X12, SP, 136)
        p.sub(X2, X10, X9)
        p.cmp_imm(X2, 7); p.blo(".p_lv")
        p.mov(X0, X9); p.adr(X1, s_where); p.mov_imm(X2, 7); p.bl("memcasecmp"); p.cbnz(X0, ".p_lv")
        p.ldp(X9, X10, SP, 120); p.ldr(X12, SP, 136); p.add_imm(X9, X9, 7); p.mov_imm(X1, 1)
        p.label(".swh")
        p.cmp(X9, X10); p.bhs(".nd"); p.ldrb_post(W0, X9, 1)
        p.cmp_imm(W0, ord("(")); p.bne(".sw2"); p.add_imm(X1, X1, 1); p.b(".swh")
        p.label(".sw2")
        p.cmp_imm(W0, ord(")")); p.bne(".swh"); p.sub_imm(X1, X1, 1); p.cbnz(X1, ".swh"); p.b(".nl")
        p.label(".p_lv")
        p.ldp(X9, X10, SP, 120); p.sub(X2, X10, X9); p.cmp_imm(X2, 5); p.blo(".cl")
        p.mov(X0, X9); p.adr(X1, s_link_ps); p.mov_imm(X2, 5); p.bl("memcasecmp")
        p.cbnz(X0, ".p_vis")
        p.ldp(X9, X10, SP, 120); p.ldr(X12, SP, 136); p.add_imm(X9, X9, 5); p.b(".nl")
        p.label(".p_vis")
        p.ldp(X9, X10, SP, 120); p.sub(X2, X10, X9); p.cmp_imm(X2, 8); p.blo(".cl")
        p.mov(X0, X9); p.adr(X1, s_vis_ps); p.mov_imm(X2, 8); p.bl("memcasecmp"); p.cbnz(X0, ".cl")
        p.ldp(X9, X10, SP, 120); p.ldr(X12, SP, 136); p.add_imm(X9, X9, 8); p.b(".nl")

        p.label(".nch")
        p.add_imm(X9, X9, 1)
        p.cmp_imm(W0, ord(" ")); p.bhi(".nns")
        p.cbz(X12, ".nl"); p.sub_imm(X1, X12, 1); p.ldrb_reg(W2, SP, X1)
        p.cmp_imm(W2, ord(" ")); p.beq(".nl"); p.cmp_imm(W2, ord(">")); p.beq(".nl")
        p.cmp_imm(W2, ord("+")); p.beq(".nl"); p.mov_imm(W0, ord(" ")); p.mov_imm(X14, 1); p.b(".nput")
        p.label(".nns")
        p.cmp_imm(W0, ord(">")); p.beq(".ncb"); p.cmp_imm(W0, ord("+")); p.bne(".nsp")
        p.label(".ncb")
        p.mov_imm(X14, 1); p.cbz(X12, ".nput")
        p.sub_imm(X1, X12, 1); p.ldrb_reg(W2, SP, X1); p.cmp_imm(W2, ord(" ")); p.bne(".nput")
        p.sub_imm(X12, X12, 1); p.b(".nput")
        p.label(".nsp")
        p.cmp_imm(W0, ord(".")); p.bne(".nhi"); p.add_imm(X13, X13, 1); p.b(".nlo")
        p.label(".nhi")
        p.cmp_imm(W0, ord("#")); p.beq(".nmh"); p.cmp_imm(W0, ord("[")); p.bne(".nlo")
        p.label(".nmh")
        p.mov_imm(X14, 1)
        p.label(".nlo")
        p.sub_imm(W1, W0, ord("A")); p.cmp_imm(W1, 25); p.bhi(".nput"); p.add_imm(W0, W0, 32)
        p.label(".nput")
        p.cmp_imm(X12, 118); p.bhs(".nl"); p.strb_reg(W0, SP, X12); p.add_imm(X12, X12, 1); p.b(".nl")

        p.label(".nd")
        p.cbz(X12, ".cl"); p.sub_imm(X1, X12, 1); p.ldrb_reg(W0, SP, X1)
        p.cmp_imm(W0, ord(" ")); p.bne(".nt"); p.sub_imm(X12, X12, 1); p.cbz(X12, ".cl")
        p.label(".nt")
        p.strb_reg(WZR, SP, X12)
        p.cmp_imm(X13, 1); p.cset(W0, "hs")
        p.cbnz(X14, ".s2"); p.cmp_imm(X13, 2); p.blo(".ar")
        p.label(".s2")
        p.mov_imm(W0, 2)

        p.label(".ar")
        p.stp(X0, X12, SP, 120)
        p.ldr(X2, STATE, ST_CSS_RULE_CNT); p.mov_imm(X3, CAP_CSS_RULES); p.cmp(X2, X3); p.bhs(".rl")
        p.add_imm(X3, X2, 1); p.str(X3, STATE, ST_CSS_RULE_CNT)
        p.ldr(X27, STATE, ST_PTR_CSS_RULES); p.add(X27, X27, X2, "lsl", 8)
        p.mov(X0, X27); p.mov_imm(X1, 0); p.mov_imm(X2, RULE_SIZE); p.bl("memset")
        p.ldp(X9, X12, SP, 120)
        p.mov(X0, X27); p.mov(X1, SP); p.add_imm(X2, X12, 1); p.bl("memcpy")
        p.ldr(X9, SP, 120); p.str(W9, X27, RULE_OFF_SPEC)
        p.mov(X0, X23); p.mov(X1, X24); p.mov(X2, X27); p.mov_imm(X3, 0); p.bl("css_apply_decl_block")
        p.ldr(W0, X27, RULE_OFF_MASK); p.cbnz(W0, ".cl")
        p.ldr(W0, X27, RULE_OFF_SPEC); p.cbz(W0, ".cl")
        p.ldr(X2, STATE, ST_CSS_RULE_CNT); p.sub_imm(X2, X2, 1); p.str(X2, STATE, ST_CSS_RULE_CNT)
        p.b(".cl")

        p.label(".dn")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=144)

    # ==================================================================
    # css_merge_rule(dst=X0, src=X1)
    # ==================================================================
    with p.func("css_merge_rule"):
        p.ldr(W2, X1, RULE_OFF_MASK); p.cbz(W2, ".dn")
        p.ldr(W3, X0, RULE_OFF_MASK); p.orr(W3, W3, W2); p.str(W3, X0, RULE_OFF_MASK)
        p.mov_imm(X5, 0)
        p.label(".ml")
        p.cmp_imm(X5, RULE_NUM_PROPS); p.bhs(".dn")
        p.lsr(W6, W2, W5); p.tbz(W6, 0, ".mn")
        p.add_imm(X7, X5, RULE_OFF_COLOR >> 2)
        p.ldr_reg(W4, X1, X7, scaled=True); p.str_reg(W4, X0, X7, scaled=True)
        p.label(".mn")
        p.add_imm(X5, X5, 1); p.b(".ml")
        p.label(".dn")
        p.ret()

    # ==================================================================
    # _css_scan_seg(cur=X0, end=X1) -> X0: next delimiter ('.', '#', '[', or end)
    # ==================================================================
    with p.func("_css_scan_seg"):
        p.label(".lp")
        p.cmp(X0, X1); p.bhs(".dn"); p.ldrb(W2, X0, 0)
        p.cmp_imm(W2, ord(".")); p.beq(".dn")
        p.cmp_imm(W2, ord("#")); p.beq(".dn")
        p.cmp_imm(W2, ord("[")); p.beq(".dn")
        p.add_imm(X0, X0, 1); p.b(".lp")
        p.label(".dn")
        p.ret()

    # ==================================================================
    # _css_match_compound(sel=X0, slen=X1, tag=X2, cls=X3, id=X4, attr_p=X5, attr_l=X6) -> X0: 1/0
    # ==================================================================
    with p.func("_css_match_compound"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)
        p.mov(X19, X0); p.add(X20, X0, X1)
        p.mov(X21, X2); p.mov(X22, X3); p.mov(X23, X4); p.mov(X24, X5); p.mov(X25, X6)
        p.cmp(X19, X20); p.bhs(".no")

        p.label(".part")
        p.cmp(X19, X20); p.bhs(".yes")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(".")); p.beq(".p_cls")
        p.cmp_imm(W0, ord("#")); p.beq(".p_id")
        p.cmp_imm(W0, ord("[")); p.beq(".p_attr")

        # Tag or #id exact match (shared tail!)
        p.mov(X26, X19); p.mov(X0, X19); p.mov(X1, X20); p.bl("_css_scan_seg")
        p.mov(X19, X0); p.sub(X27, X19, X26); p.mov(X9, X21); p.b(".exact_cmp")

        p.label(".p_id")
        p.add_imm(X19, X19, 1); p.mov(X26, X19); p.mov(X0, X19); p.mov(X1, X20); p.bl("_css_scan_seg")
        p.mov(X19, X0); p.sub(X27, X19, X26); p.mov(X9, X23)

        p.label(".exact_cmp")
        p.str(X9, SP, 0); p.mov(X0, X9); p.bl("strlen"); p.cmp(X0, X27); p.bne(".no")
        p.ldr(X0, SP, 0); p.mov(X1, X26); p.mov(X2, X27); p.bl("memcasecmp"); p.cbnz(X0, ".no")
        p.b(".part")

        p.label(".p_cls")
        p.add_imm(X19, X19, 1); p.mov(X26, X19); p.mov(X0, X19); p.mov(X1, X20); p.bl("_css_scan_seg")
        p.mov(X19, X0); p.sub(X27, X19, X26); p.cbz(X27, ".no")
        p.ldrb(W0, X22, 0); p.cbz(W0, ".no"); p.mov(X9, X22)
        p.label(".ct")
        p.ldrb(W0, X9, 0); p.cbz(W0, ".no"); p.cmp_imm(W0, ord(" ")); p.bhi(".cm")
        p.add_imm(X9, X9, 1); p.b(".ct")
        p.label(".cm")
        p.mov(X10, X9)
        p.label(".ce")
        p.ldrb(W0, X9, 0); p.cbz(W0, ".cc"); p.cmp_imm(W0, ord(" ")); p.bls(".cc")
        p.add_imm(X9, X9, 1); p.b(".ce")
        p.label(".cc")
        p.sub(X11, X9, X10); p.cmp(X11, X27); p.bne(".ct")
        p.str(X9, SP, 0); p.mov(X0, X10); p.mov(X1, X26); p.mov(X2, X27); p.bl("memcasecmp")
        p.ldr(X9, SP, 0); p.cbnz(X0, ".ct"); p.b(".part")

        p.label(".p_attr")
        p.add_imm(X19, X19, 1); p.mov(X26, X19); p.mov_imm(X9, 0)
        p.label(".as")
        p.cmp(X19, X20); p.bhs(".no"); p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("]")); p.beq(".ae")
        p.cmp_imm(W0, ord("=")); p.bne(".ai"); p.cbnz(X9, ".ai"); p.mov(X9, X19)
        p.label(".ai")
        p.add_imm(X19, X19, 1); p.b(".as")
        p.label(".ae")
        p.mov(X27, X19); p.add_imm(X19, X19, 1); p.cbz(X25, ".no")
        p.cbnz(X9, ".an2"); p.mov(X9, X27)
        p.label(".an2")
        p.sub(X10, X9, X26); p.stp(X9, X27, SP, 0); p.str(X10, SP, 16)
        p.mov(X0, X24); p.mov(X1, X25); p.mov(X2, X26); p.mov(X3, X10); p.bl("_css_find_ci"); p.cbz(X0, ".no")
        p.ldp(X9, X27, SP, 0); p.ldr(X10, SP, 16); p.cmp(X9, X27); p.beq(".part")
        p.add(X0, X0, X10); p.add(X1, X24, X25)
        p.label(".avs")
        p.cmp(X0, X1); p.bhs(".no"); p.ldrb(W2, X0, 0)
        p.cmp_imm(W2, ord("=")); p.beq(".ave"); p.cmp_imm(W2, ord(" ")); p.bhi(".no")
        p.add_imm(X0, X0, 1); p.b(".avs")
        p.label(".ave")
        p.add_imm(X0, X0, 1); p.cmp(X0, X1); p.bhs(".no"); p.ldrb(W2, X0, 0)
        p.cmp_imm(W2, ord('"')); p.beq(".avq"); p.cmp_imm(W2, ord("'")); p.bne(".avc")
        p.label(".avq")
        p.add_imm(X0, X0, 1)
        p.label(".avc")
        p.add_imm(X9, X9, 1); p.cmp(X9, X27); p.bhs(".no"); p.ldrb(W2, X9, 0)
        p.cmp_imm(W2, ord('"')); p.beq(".evq"); p.cmp_imm(W2, ord("'")); p.bne(".evg")
        p.label(".evq")
        p.add_imm(X9, X9, 1); p.sub_imm(X27, X27, 1)
        p.label(".evg")
        p.sub(X2, X27, X9); p.add(X3, X0, X2); p.cmp(X3, X1); p.bhi(".no")
        p.mov(X1, X9); p.bl("memcasecmp"); p.cbnz(X0, ".no"); p.b(".part")

        p.label(".yes")
        p.mov_imm(X0, 1); p.b(".dn")
        p.label(".no")
        p.mov_imm(X0, 0)
        p.label(".dn")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)

    # ==================================================================
    # css_match_element(tag=X0, cls=X1, id=X2, attr_p=X3, attr_l=X4, out_props=X5)
    # ==================================================================
    with p.func("css_match_element"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)
        p.stp(X3, X4, SP, 0); p.mov(X22, X5)
        p.mov(X0, X22); p.mov_imm(X1, 0); p.mov_imm(X2, RULE_SIZE); p.bl("memset")
        p.ldr(X23, STATE, ST_PTR_CSS_RULES); p.ldr(X24, STATE, ST_CSS_RULE_CNT)

        p.mov_imm(X27, 0)
        p.label(".sl")
        p.cmp_imm(X27, 3); p.bhs(".dn"); p.mov_imm(X25, 0)
        p.label(".rl")
        p.cmp(X25, X24); p.bhs(".sn")
        p.add(X26, X23, X25, "lsl", 8)
        p.ldr(W0, X26, RULE_OFF_SPEC); p.cmp(X0, X27); p.bne(".rn")
        p.ldr(W0, X26, RULE_OFF_MASK); p.cbz(W0, ".rn")
        p.ldrb(W0, X26, 0); p.cbz(W0, ".rn")

        p.mov(X0, X26); p.bl("strlen"); p.str(X0, SP, 16)
        p.mov(X9, X0); p.mov_imm(X10, 0); p.mov_imm(X11, -1)
        p.label(".fc")
        p.cbz(X9, ".gc"); p.sub_imm(X9, X9, 1); p.ldrb_reg(W1, X26, X9)
        p.cmp_imm(W1, ord("]")); p.bne(".fo"); p.add_imm(X10, X10, 1); p.b(".fc")
        p.label(".fo")
        p.cmp_imm(W1, ord("[")); p.bne(".fs"); p.cbz(X10, ".fc"); p.sub_imm(X10, X10, 1); p.b(".fc")
        p.label(".fs")
        p.cbnz(X10, ".fc")
        p.cmp_imm(W1, ord(" ")); p.beq(".fh"); p.cmp_imm(W1, ord(">")); p.beq(".fh")
        p.cmp_imm(W1, ord("+")); p.bne(".fc")
        p.label(".fh")
        p.mov(X11, X9)

        p.label(".gc")
        p.str(X11, SP, 24); p.ldr(X1, SP, 16); p.mov(X0, X26)
        p.cmp_imm(X11, 0); p.blt(".mc")
        p.add_imm(X0, X11, 1); p.add(X0, X26, X0); p.sub(X1, X1, X11); p.sub_imm(X1, X1, 1)
        p.label(".mc")
        p.mov(X2, X19); p.mov(X3, X20); p.mov(X4, X21); p.ldp(X5, X6, SP, 0)
        p.bl("_css_match_compound"); p.cbz(X0, ".rn")

        p.ldr(X11, SP, 24); p.cmp_imm(X11, 0); p.blt(".app")
        p.ldrb_reg(W12, X26, X11); p.str(X12, SP, 32)
        p.mov(X9, X11); p.mov_imm(X13, 0)
        p.label(".as")
        p.cbz(X9, ".ag"); p.sub_imm(X9, X9, 1); p.ldrb_reg(W1, X26, X9)
        p.cmp_imm(W1, ord(" ")); p.beq(".ah"); p.cmp_imm(W1, ord(">")); p.beq(".ah")
        p.cmp_imm(W1, ord("+")); p.bne(".as")
        p.label(".ah")
        p.add_imm(X13, X9, 1)
        p.label(".ag")
        p.cmp_imm(W12, ord("+")); p.bne(".aw")
        p.cbz(X13, ".app"); p.sub_imm(X11, X13, 1); p.mov_imm(X13, 0)
        p.label(".aw")
        p.add(X0, X26, X13); p.sub(X1, X11, X13); p.stp(X0, X1, SP, 40)
        p.ldr(X9, STATE, ST_PTR_SCRATCH); p.add_imm(X10, X9, LAY_VARS)
        p.ldr(X10, X10, LV_DEPTH); p.sub_imm(X10, X10, 1); p.str(X10, SP, 56)
        p.label(".stl")
        p.ldr(X10, SP, 56); p.cmp_imm(X10, 1); p.blt(".rn")
        p.ldr(X9, STATE, ST_PTR_SCRATCH); p.add_imm(X9, X9, LAY_STACK_BASE)
        p.mov_imm(X11, SF_SIZE); p.madd(X9, X10, X11, X9)
        p.ldp(X0, X1, SP, 40); p.add_imm(X2, X9, SF_TAG); p.add_imm(X3, X9, SF_CLASS)
        p.add_imm(X4, X9, SF_ID); p.mov_imm(X5, 0); p.mov_imm(X6, 0)
        p.bl("_css_match_compound"); p.cbnz(X0, ".app")
        p.ldr(X12, SP, 32); p.cmp_imm(W12, ord(">")); p.beq(".rn")
        p.ldr(X10, SP, 56); p.sub_imm(X10, X10, 1); p.str(X10, SP, 56); p.b(".stl")

        p.label(".app")
        p.mov(X0, X22); p.mov(X1, X26); p.bl("css_merge_rule")
        p.label(".rn")
        p.add_imm(X25, X25, 1); p.b(".rl")
        p.label(".sn")
        p.add_imm(X27, X27, 1); p.b(".sl")
        p.label(".dn")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)

    # ==================================================================
    # css_fetch_external(href_cstr=X0): reuses `_load_local_file` & `_img_fetch_remote`!
    # ==================================================================
    with p.func("css_fetch_external"):
        p.prologue([X19, X20, X21])
        p.mov(X19, X0); p.ldrb(W0, X19, 0); p.cbz(W0, ".dn")
        p.ldr(X0, STATE, ST_CSS_FETCH_CNT); p.cmp_imm(X0, 8); p.bhs(".dn")
        p.add_imm(X0, X0, 1); p.str(X0, STATE, ST_CSS_FETCH_CNT)
        p.ldr(X20, STATE, ST_PTR_IMG_POOL); p.mov_imm(X9, IMG_TMP_FILE); p.add(X21, X20, X9)

        if has_net:
            p.mov(X0, X19); p.adr(X1, s_http_p); p.mov_imm(X2, 7); p.bl("strncasecmp"); p.cbz(X0, ".rem")
            p.mov(X0, X19); p.adr(X1, s_https_p); p.mov_imm(X2, 8); p.bl("strncasecmp"); p.cbz(X0, ".rem")
            p.mov(X0, X19); p.adr(X1, s_file_p); p.mov_imm(X2, 7); p.bl("strncasecmp"); p.cbz(X0, ".loc")
            p.ldr(X0, STATE, ST_URL_SCHEME); p.cmp_imm(X0, 2); p.bne(".rem")
            p.label(".loc")
            p.mov(X0, X19); p.mov(X1, X21); p.mov_imm(X2, 0x7D000); p.bl("_load_local_file"); p.b(".prs")
            p.label(".rem")
            p.mov_imm(X9, 0x7E000); p.add(X1, X21, X9); p.mov(X0, X19); p.bl("resolve_url")
            p.mov(X1, X21); p.mov_imm(X2, 0x7D000); p.bl("_img_fetch_remote")
            p.label(".prs")
            p.cbz(X0, ".dn"); p.mov(X1, X0); p.mov(X0, X21); p.bl("css_parse_stylesheet")
        p.label(".dn")
        p.epilogue([X19, X20, X21])
