"""Stage 3+5: Pure AArch64 machine-code HTML5 tokenizer, CSS3 cascade & Flexbox/Box layout engine.

Parses real-world HTML5 + external `<link rel="stylesheet">` + inline `<style>` + inline `style=""`
+ HTML entities directly into a compact 64-byte display list (`BUF_DRAW_CMDS`) and link hit-test
table (`BUF_LINKS`), with proportional word-wrapping, real CSS Flexbox (`row`/`column`,
`justify-content`, `align-items`, `gap`, `inline-flex`), inline-block pills, CSS Grid columns,
`text-align: center/right`, `border-radius`, `min-height`, scaled/inline images, and `<form>`/`<input>`.
"""

from __future__ import annotations
import struct
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, FP, LR, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .mod_css import (
    emit_css,
    COLOR_NONE, COLOR_INHERIT,
    DISP_INLINE, DISP_BLOCK, DISP_NONE, DISP_FLEX, DISP_INLINE_FLEX, DISP_INLINE_BLOCK, DISP_GRID,
    LEN_CH_TAG,
    RULE_SIZE, RULE_OFF_MASK,
    RULE_OFF_COLOR, RULE_OFF_BG, RULE_OFF_FSIZE, RULE_OFF_MAR_TOP, RULE_OFF_MAR_X,
    RULE_OFF_PAD_Y, RULE_OFF_PAD_X, RULE_OFF_BDW, RULE_OFF_DISP, RULE_OFF_ALIGN,
    RULE_OFF_WIDTH, RULE_OFF_BOLD, RULE_OFF_BDCOL, RULE_OFF_MAR_BOT, RULE_OFF_HEIGHT,
    RULE_OFF_MIN_H, RULE_OFF_RADIUS, RULE_OFF_GAP, RULE_OFF_FLEX_DIR, RULE_OFF_JUSTIFY,
    RULE_OFF_ALIGN_IT, RULE_OFF_TEXT_XF, RULE_OFF_TEXT_DEC, RULE_OFF_LIST_ST,
    RULE_OFF_OVERFLOW, RULE_OFF_POSITION, RULE_OFF_MAX_W, RULE_OFF_GRID_COL,
    CSS_M_COLOR, CSS_M_BG, CSS_M_FSIZE, CSS_M_MAR_TOP, CSS_M_MAR_X,
    CSS_M_PAD_Y, CSS_M_PAD_X, CSS_M_BDW, CSS_M_DISP, CSS_M_ALIGN,
    CSS_M_WIDTH, CSS_M_BOLD, CSS_M_BDCOL, CSS_M_MAR_BOT, CSS_M_HEIGHT,
    CSS_M_MIN_H, CSS_M_RADIUS, CSS_M_GAP, CSS_M_FLEX_DIR, CSS_M_JUSTIFY,
    CSS_M_ALIGN_IT, CSS_M_TEXT_XF, CSS_M_TEXT_DEC, CSS_M_LIST_ST,
    CSS_M_OVERFLOW, CSS_M_POSITION, CSS_M_MAX_W, CSS_M_GRID_COL,
    SF_SIZE, SF_TAG, SF_CLASS, SF_ID, LAY_STACK_BASE, LAY_VARS, LV_DEPTH,
)
from .state import (
    ST_WIN_W, ST_WIN_H, ST_HTTP_BODY_PTR, ST_HTTP_BODY_LEN, ST_CONTENT_TYPE,
    ST_DOC_HEIGHT, ST_SCROLL_Y, ST_DRAW_CNT, ST_TEXT_POOL_POS,
    ST_LINK_CNT, ST_CSS_RULE_CNT, ST_CSS_VAR_CNT, ST_CSS_FETCH_CNT,
    ST_TITLE_LEN, ST_PAGE_BG, ST_IMG_POOL_POS, ST_IMG_FETCH_CNT,
    ST_INP_CNT, ST_INP_FOCUS, FORM_INP_OFF, CAP_FORM_INP,
    INP_OFF_X, INP_OFF_Y, INP_OFF_W, INP_OFF_H, INP_OFF_VLEN, INP_OFF_SUBMIT,
    INP_OFF_NAME, INP_OFF_ACTION, INP_OFF_VAL,
    ST_PTR_URL, ST_PTR_URL_INPUT, ST_PTR_TITLE, ST_PTR_SCRATCH, ST_PTR_LINKS,
    ST_PTR_DRAW_CMDS, ST_PTR_TEXT_POOL,
    ST_PTR_FONT_VEC, ST_FONT_READY, FV_GLYPHS_OFF,
    CAP_DRAW_CMDS, CAP_TEXT_POOL, CAP_LINKS,
    CHROME_TOP_H, CHROME_BOT_H,
)

# Display command types (64 bytes per command in BUF_DRAW_CMDS)
CMD_TEXT        = 0
CMD_FILL_RECT   = 1
CMD_BORDER_RECT = 2
CMD_HR_LINE     = 3
CMD_IMAGE       = 4

CMD_SIZE        = 64
CMD_OFF_TYPE    = 0x00
CMD_OFF_FLAGS   = 0x04
CMD_OFF_X       = 0x08
CMD_OFF_Y       = 0x0C
CMD_OFF_W       = 0x10
CMD_OFF_H       = 0x14
CMD_OFF_FG      = 0x18
CMD_OFF_BG      = 0x1C
CMD_OFF_PTR     = 0x20
CMD_OFF_LEN     = 0x28
CMD_OFF_CHARW   = 0x2C
CMD_OFF_LINKIDX = 0x30
CMD_OFF_EXTRA   = 0x34

# Text/style flags
FLG_BOLD        = 1 << 0
FLG_ITALIC      = 1 << 1
FLG_UNDERLINE   = 1 << 2
FLG_LINK        = 1 << 3
FLG_CODE        = 1 << 4
FLG_PRE         = 1 << 5
FLG_LIST_OL     = 1 << 6
FLG_UPPER       = 1 << 7
FLG_LOWER       = 1 << 8
FLG_NOLIST      = 1 << 9

# Link entry (256 bytes each in BUF_LINKS)
LINK_SIZE       = 256
LINK_OFF_X      = 0x00
LINK_OFF_Y      = 0x04
LINK_OFF_W      = 0x08
LINK_OFF_H      = 0x0C
LINK_OFF_HREF   = 0x10

# Layout scratch workspace inside 64 KB BUF_SCRATCH:
LAY_TAG_BUF     = 0x0000   # 64 B
LAY_ID_BUF      = 0x0040   # 64 B
LAY_CLASS_BUF   = 0x0080   # 256 B
LAY_STYLE_BUF   = 0x0180   # 512 B
LAY_HREF_BUF    = 0x0380   # 256 B
LAY_BGATTR_BUF  = 0x0480   # 64 B
LAY_ALT_BUF     = 0x04C0   # 128 B
LAY_SRC_BUF     = 0x0540   # 256 B
LAY_NAME_BUF    = 0x0640   # 32 B
LAY_TYPE_BUF    = 0x0660   # 24 B
LAY_VAL_BUF     = 0x0678   # 96 B
LAY_PH_BUF      = 0x06D8   # 64 B
LAY_FORM_ACTION = 0x0718   # 96 B
LAY_ACT_ATTR    = 0x0778   # 96 B
LAY_METHOD_BUF  = 0x07D8   # 16 B
LAY_REL_BUF     = 0x07E8   # 32 B
LAY_WATTR_BUF   = 0x0808   # 16 B
LAY_HATTR_BUF   = 0x0818   # 16 B
# LAY_STACK_BASE = 0x1000  (64 * 160 B = 0x2800 -> 0x1000..0x37FF)
LAY_ACTIVE_HREF = 0x3800   # 256 B
LAY_TEMP_PROPS  = 0x3900   # 256 B (RULE_SIZE)
LAY_HTML_PROPS  = 0x3A00   # 256 B (scratch for <body> -> <html> canvas bg lookup)
# LAY_VARS       = 0x3B00  (256 B)
LAY_WORD_BUF    = 0x3C00   # 1024 B
LAY_ANCHORS     = 0x4000   # 512 * 32 B = 16 KB (0x4000..0x7FFF)
LAY_FLEX_ITEMS  = 0x8000   # 64 * 512 B = 32 KB (0x8000..0xFFFF)
CAP_ANCHORS     = 512
ANC_SIZE        = 32
ANC_OFF_Y       = 24

# Per-depth flex/box scratch (512 B at LAY_FLEX_ITEMS + depth * 512)
FI_CNT          = 0x00
FI_CUR_X        = 0x04
FI_ROW_Y        = 0x08
FI_MAX_Y        = 0x0C
FI_START_LK     = 0x10
FI_SAVE_Y       = 0x14
FI_SAVE_X       = 0x18
FI_MAX_X        = 0x1C
FI_ARR          = 0x20
FI_MAX_CH       = 28

# Offsets inside LAY_VARS
LV_CUR_X           = 0x00
LV_CUR_Y           = 0x08
LV_LINE_H          = 0x10
LV_IN_TITLE        = 0x20
LV_IN_STYLE        = 0x28
LV_HIDDEN_DEPTH    = 0x30
LV_NEED_SPACE      = 0x38
LV_AT_LINE_START   = 0x40
LV_LINE_CMD_IDX    = 0x48
LV_LINE_FG         = 0x50
LV_LINE_FLAGS      = 0x58
LV_LINE_CHARW      = 0x60
LV_LINE_LINK       = 0x68
LV_IS_LIGHT_PG     = 0x70
LV_VIEW_W          = 0x78
LV_STYLE_START     = 0x80
LV_IN_SCRIPT       = 0x88
LV_ANCHOR_CNT      = 0x90
LV_SRC_PTR         = 0x98
LV_SRC_LEN         = 0xA0
LV_FORM_POST       = 0xA8
LV_LINE_START_CMD  = 0xB0
LV_LINE_START_LINK = 0xB8
LV_RAW_ATTR_PTR    = 0xC0
LV_RAW_ATTR_LEN    = 0xC8

# StyleFrame offsets (SF_SIZE = 160 B)
SF_COLOR        = 0x54
SF_BG           = 0x58
SF_CHARW        = 0x5C
SF_FLAGS        = 0x60
SF_DISP         = 0x64
SF_LEFT_X       = 0x68
SF_RIGHT_X      = 0x6C
SF_BOX_TOP_Y    = 0x70
SF_BOX_LEFT_X   = 0x74
SF_BG_CMD       = 0x78
SF_BD_CMD       = 0x7C
SF_PAD_Y        = 0x80
SF_PAD_X        = 0x82
SF_MAR_BOT      = 0x84
SF_LIST_CNT     = 0x86
SF_ALIGN        = 0x88
SF_LINK_ACTIVE  = 0x89
SF_FLEX_DIR     = 0x8A
SF_JUSTIFY      = 0x8B
SF_ALIGN_IT     = 0x8C
SF_POS          = 0x8D
SF_IS_INL_BOX   = 0x8E
SF_GRID_COLS    = 0x8F
SF_BD_W         = 0x90
SF_BD_COL       = 0x94
SF_RADIUS       = 0x98
SF_GAP          = 0x9A
SF_MIN_H        = 0x9C
SF_START_CMD    = 0x9E

DEFAULT_DARK_BG = 0x000F172A
DEFAULT_DARK_FG = 0x00E2E8F0
DEFAULT_DARK_LK = 0x0038BDF8
DEFAULT_LITE_FG = 0x001E293B
DEFAULT_LITE_LK = 0x001D4ED8


def emit_html_css(p: Program, has_img: bool = False, has_js: bool = False) -> None:
    """Emit CSS3 engine, proportional TrueType text metrics, HTML5 tokenizer, and Flexbox/Box layout engine."""

    emit_css(p, has_net=has_img)

    entities = [
        ("amp", ord("&")), ("lt", ord("<")), ("gt", ord(">")), ("quot", ord('"')),
        ("apos", ord("'")), ("nbsp", ord(" ")), ("mdash", ord("-")), ("ndash", ord("-")),
        ("bull", ord("*")), ("middot", ord("*")), ("copy", ord("c")), ("raquo", ord(">")),
        ("laquo", ord("<")), ("rsaquo", ord(">")), ("lsaquo", ord("<")), ("hellip", ord(".")),
        ("rsquo", ord("'")), ("lsquo", ord("'")), ("rdquo", ord('"')), ("ldquo", ord('"')),
        ("trade", ord("T")), ("rarr", ord(">")), ("larr", ord("<")),
    ]
    ent_tbl = bytearray()
    for name, ch in entities:
        nb = name.encode("ascii")
        ent_tbl += bytes([len(nb), ch]) + nb
    ent_tbl += b"\x00"
    lbl_ent_tbl = p.rodata(bytes(ent_tbl), align=1, name="html_named_entities", dedup=False)

    lbl_void_tags   = p.rodata(b"meta\0area\0base\0col\0wbr\0source\0\0", align=1)
    lbl_hidden_tags = p.rodata(b"head\0script\0noscript\0svg\0template\0canvas\0\0", align=1)
    lbl_block_divs  = p.rodata(b"div\0section\0article\0main\0header\0footer\0nav\0aside\0form\0center\0dl\0figure\0figcaption\0\0", align=1)
    lbl_ac_same     = p.rodata(b"li\0p\0tr\0td\0th\0\0", align=1)
    lbl_inp_skip    = p.rodata(b"hidden\0checkbox\0radio\0\0", align=1)
    lbl_inp_sub     = p.rodata(b"submit\0button\0\0", align=1)

    ua_tag_defs = [
        ("h1",     1, 16, FLG_BOLD,      14, 0,  1),
        ("h2",     1, 12, FLG_BOLD,      12, 0,  1),
        ("h3",     1, 10, FLG_BOLD,      10, 0,  1),
        ("h4",     1,  8, FLG_BOLD,       8, 0,  1),
        ("h5",     1,  8, FLG_BOLD,       8, 0,  1),
        ("h6",     1,  8, FLG_BOLD,       8, 0,  1),
        ("dt",     1,  8, FLG_BOLD,       8, 0,  1),
        ("p",      1,  0, 0,             10, 0,  1),
        ("dd",     1,  0, 0,              0, 24, 0),
        ("ul",     1,  0, 0,              6, 24, 3),
        ("ol",     1,  0, FLG_LIST_OL,    6, 28, 1),
        ("li",     1,  0, 0,              4, 0,  0),
        ("table",  1,  0, 0,              6, 0,  1),
        ("tr",     1,  0, 0,              2, 0,  0),
        ("th",     0,  0, FLG_BOLD,       0, 0,  4),
        ("b",      0,  0, FLG_BOLD,       0, 0,  0),
        ("strong", 0,  0, FLG_BOLD,       0, 0,  0),
        ("i",      0,  0, FLG_ITALIC,     0, 0,  0),
        ("em",     0,  0, FLG_ITALIC,     0, 0,  0),
        ("u",      0,  0, FLG_UNDERLINE,  0, 0,  0),
    ]
    ua_tbl = bytearray()
    for tname, disp, cw, flg, my, ind, spec in ua_tag_defs:
        nb = tname.encode("ascii")
        ua_tbl += bytes([len(nb), disp, cw, flg, my, ind, spec]) + nb + b"\x00"
    ua_tbl += b"\x00"
    lbl_ua_tbl = p.rodata(bytes(ua_tbl), align=1, name="html_ua_defaults", dedup=False)

    # Compact scalar CSS-to-StyleFrame copy table: [u8 bit, u8 dst_off, u8 kind] + [0xFF]
    # kind: 0=u8@X27, 1=u16@X27, 2=u32@X27, 3=u16_c64@X27, 4=u16_c900@X27, 5=u16_c80@X27, 6=u64_c80@SP
    sf_copy_defs = [
        (9,  SF_ALIGN,    0), (18, SF_FLEX_DIR, 0), (19, SF_JUSTIFY,  0),
        (20, SF_ALIGN_IT, 0), (25, SF_POS,      0), (27, SF_GRID_COLS,0),
        (16, SF_RADIUS,   1), (17, SF_GAP,      3), (15, SF_MIN_H,    4),
        (13, SF_MAR_BOT,  5), (7,  SF_BD_W,     2), (12, SF_BD_COL,   2),
        (3,  24,          6), (5,  40,          6), (6,  32,          6),
    ]
    sf_copy_tbl = bytearray()
    for bit, off, kind in sf_copy_defs:
        sf_copy_tbl += bytes([bit, off, kind])
    sf_copy_tbl += b"\xFF"
    lbl_sf_copy = p.rodata(bytes(sf_copy_tbl), align=1, name="css_sf_copy", dedup=False)

    t_title      = p.cstr("title")
    t_style      = p.cstr("style")
    t_script     = p.cstr("script")
    t_link       = p.cstr("link")
    t_html       = p.cstr("html")
    t_body       = p.cstr("body")
    t_form       = p.cstr("form")
    t_li         = p.cstr("li")
    t_pre        = p.cstr("pre")
    t_code       = p.cstr("code")
    t_blockquote = p.cstr("blockquote")
    t_td         = p.cstr("td")
    t_th         = p.cstr("th")
    t_a          = p.cstr("a")
    t_mark       = p.cstr("mark")
    t_br         = p.cstr("br")
    t_hr         = p.cstr("hr")
    t_img        = p.cstr("img")
    t_input      = p.cstr("input")
    t_dt         = p.cstr("dt")
    t_dd         = p.cstr("dd")
    s_stylesheet = p.cstr("stylesheet")
    s_empty      = p.cstr("")

    attr_defs = [
        ("href",        LAY_HREF_BUF,   250),
        ("style",       LAY_STYLE_BUF,  500),
        ("class",       LAY_CLASS_BUF,  250),
        ("id",          LAY_ID_BUF,      60),
        ("bgcolor",     LAY_BGATTR_BUF,  60),
        ("alt",         LAY_ALT_BUF,    120),
        ("src",         LAY_SRC_BUF,    250),
        ("action",      LAY_ACT_ATTR,    94),
        ("name",        LAY_NAME_BUF,    22),
        ("type",        LAY_TYPE_BUF,    20),
        ("value",       LAY_VAL_BUF,     90),
        ("placeholder", LAY_PH_BUF,      60),
        ("method",      LAY_METHOD_BUF,  14),
        ("rel",         LAY_REL_BUF,     30),
        ("width",       LAY_WATTR_BUF,   14),
        ("height",      LAY_HATTR_BUF,   14),
    ]
    attr_tbl = bytearray()
    for aname, doff, mlen in attr_defs:
        nb = aname.encode("ascii")
        attr_tbl += struct.pack("<BHH", len(nb), doff, mlen) + nb
    attr_tbl += b"\x00"
    lbl_attr_tbl = p.rodata(bytes(attr_tbl), align=1, name="html_attr_defs", dedup=False)

    v_post       = p.cstr("post")
    s_def_search = p.cstr("Search")
    s_def_q      = p.cstr("q")
    s_bullet     = p.cstr("* ")
    s_dotsp      = p.cstr(". ")
    s_img_open   = p.cstr("[IMG: ")
    s_img_close  = p.cstr("]")

    # ==================================================================
    # font_char_adv(ch=W0, char_w=X1, flags=W2) -> X0: TrueType proportional px advance
    # Reads unpacked EM advance width (1/64 of px_h = 1/32 of char_w) from BUF_FONT_VEC!
    # ==================================================================
    with p.func("font_char_adv"):
        if not has_img:
            p.mov(X0, X1); p.ret()
        else:
            p.tst_imm(W2, FLG_CODE | FLG_PRE); p.bne(".mono")
            p.ldr(X3, STATE, ST_FONT_READY); p.cbz(X3, ".init_slow")
            p.label(".ready")
            p.sub_imm(W0, W0, 32)
            p.cmp_imm(W0, 94); p.bhi(".mono")
            p.ldr(X3, STATE, ST_PTR_FONT_VEC); p.add_imm(X3, X3, FV_GLYPHS_OFF)
            p.add(X3, X3, X0, "lsl", 3); p.ldrb(W3, X3, 0)
            p.mul(X4, X3, X1); p.add_imm(X4, X4, 16); p.lsr_imm(X4, X4, 5)
            p.tst_imm(W2, FLG_BOLD); p.beq(".ret4")
            p.cbz(W0, ".ret4")
            p.lsr_imm(X5, X1, 4); p.add_imm(X5, X5, 1); p.add(X4, X4, X5)
            p.label(".ret4")
            p.mov(X0, X4); p.ret()
            p.label(".mono")
            p.mov(X0, X1); p.ret()
            p.label(".init_slow")
            p.stp_pre(FP, LR, SP, -48); p.stp(X0, X1, SP, 16); p.str(X2, SP, 32)
            p.bl("vec_font_init")
            p.ldr(X2, SP, 32); p.ldp(X0, X1, SP, 16); p.ldp_post(FP, LR, SP, 48)
            p.b(".ready")

    # ==================================================================
    # text_measure_px(ptr=X0, len=X1, char_w=X2, flags=W3) -> X0: px width
    # ==================================================================
    with p.func("text_measure_px"):
        p.tst_imm(W3, FLG_CODE | FLG_PRE); p.beq(".prop")
        p.mul(X0, X1, X2); p.ret()
        p.label(".prop")
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(W22, W3); p.mov_imm(X23, 0)
        p.label(".lp")
        p.cbz(X20, ".ret")
        p.ldrb_post(W0, X19, 1); p.mov(X1, X21); p.mov(W2, W22); p.bl("font_char_adv")
        p.add(X23, X23, X0); p.sub_imm(X20, X20, 1); p.b(".lp")
        p.label(".ret")
        p.mov(X0, X23)
        p.epilogue([X19, X20, X21, X22, X23])

    # ==================================================================
    # _color_is_light(rgb=W0) -> W0: 1 if bright (3*R + 6*G + B > 1100), else 0
    # ==================================================================
    with p.func("_color_is_light"):
        p.ubfx(W1, W0, 16, 8); p.ubfx(W2, W0, 8, 8); p.and_imm(W3, W0, 0xFF)
        p.add(W1, W1, W1, "lsl", 1); p.add(W2, W2, W2, "lsl", 1)
        p.add(W1, W1, W2, "lsl", 1); p.add(W1, W1, W3)
        p.cmp_imm(W1, 1100); p.cset(W0, "hi"); p.ret()

    # ==================================================================
    # _in_tag_list(tag=X0, nul_list=X1) -> X0: 1 or 0
    # ==================================================================
    with p.func("_in_tag_list"):
        p.prologue([X19, X20])
        p.mov(X19, X0); p.mov(X20, X1)
        p.label(".loop")
        p.ldrb(W0, X20, 0); p.cbz(W0, ".no")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("strcmp"); p.cbz(X0, ".yes")
        p.mov(X0, X20); p.bl("strlen"); p.add(X20, X20, X0); p.add_imm(X20, X20, 1); p.b(".loop")
        p.label(".yes")
        p.mov_imm(X0, 1); p.b(".done")
        p.label(".no")
        p.mov_imm(X0, 0)
        p.label(".done")
        p.epilogue([X19, X20])

    # ==================================================================
    # _lay_shift_range(cmd0=X0, cmd1=X1, lk0=X2, lk1=X3, dx=X4, dy=X5)
    # ==================================================================
    with p.func("_lay_shift_range"):
        p.orr(X9, X4, X5); p.cbz(X9, ".done")
        p.ldr(X9, STATE, ST_PTR_DRAW_CMDS)
        p.label(".cl")
        p.cmp(X0, X1); p.bhs(".lks")
        p.add(X10, X9, X0, "lsl", 6)
        p.ldrsw(X11, X10, CMD_OFF_X); p.add(X11, X11, X4); p.str(W11, X10, CMD_OFF_X)
        p.ldrsw(X11, X10, CMD_OFF_Y); p.add(X11, X11, X5); p.str(W11, X10, CMD_OFF_Y)
        p.add_imm(X0, X0, 1); p.b(".cl")
        p.label(".lks")
        p.ldr(X9, STATE, ST_PTR_LINKS)
        p.label(".ll")
        p.cmp(X2, X3); p.bhs(".done")
        p.add(X10, X9, X2, "lsl", 8)
        p.ldrsw(X11, X10, LINK_OFF_X); p.add(X11, X11, X4); p.str(W11, X10, LINK_OFF_X)
        p.ldrsw(X11, X10, LINK_OFF_Y); p.add(X11, X11, X5); p.str(W11, X10, LINK_OFF_Y)
        p.add_imm(X2, X2, 1); p.b(".ll")
        p.label(".done")
        p.ret()

    # ==================================================================
    # _lay_shift_inner(frame=X0, fi=X1, dy=X2): shifts inner children vertically skipping bg/bd
    # ==================================================================
    with p.func("_lay_shift_inner"):
        p.mov(X5, X2); p.mov(X9, X0); p.mov(X10, X1)
        p.ldrh(W0, X9, SF_START_CMD)
        p.ldrsw(X1, X9, SF_BG_CMD); p.cmp(X1, X0); p.blt(".s1"); p.add_imm(X0, X1, 1)
        p.label(".s1")
        p.ldrsw(X1, X9, SF_BD_CMD); p.cmp(X1, X0); p.blt(".s2"); p.add_imm(X0, X1, 1)
        p.label(".s2")
        p.ldr(X1, STATE, ST_DRAW_CNT); p.ldrsw(X2, X10, FI_START_LK); p.ldr(X3, STATE, ST_LINK_CNT)
        p.mov_imm(X4, 0); p.b("_lay_shift_range")

    # ==================================================================
    # _lay_backpatch_wh(frame=X0, w=X1, h=X2): patches SF_BG_CMD & SF_BD_CMD (w<0 -> h only)
    # ==================================================================
    with p.func("_lay_backpatch_wh"):
        p.ldr(X9, STATE, ST_PTR_DRAW_CMDS)
        for off in (SF_BG_CMD, SF_BD_CMD):
            nl = p.fresh("bp")
            p.ldrsw(X10, X0, off); p.cmp_imm(X10, 0); p.blt(nl)
            p.add(X11, X9, X10, "lsl", 6); p.str(W2, X11, CMD_OFF_H)
            p.cmp_imm(X1, 0); p.blt(nl); p.str(W1, X11, CMD_OFF_W)
            p.label(nl)
        p.ret()

    # ==================================================================
    # _lay_reset_cur(x=X0, y=X1, keep_line=X2)
    # ==================================================================
    with p.func("_lay_reset_cur"):
        p.ldr(X9, STATE, ST_PTR_SCRATCH); p.add_imm(X9, X9, LAY_VARS)
        p.str(X0, X9, LV_CUR_X); p.str(X1, X9, LV_CUR_Y)
        p.mov_imm(X10, 1);  p.str(X10, X9, LV_AT_LINE_START)
        p.mov_imm(X10, -1); p.str(X10, X9, LV_LINE_CMD_IDX)
        p.cbnz(X2, ".dn")
        p.str(XZR, X9, LV_LINE_H)
        p.ldr(X10, STATE, ST_DRAW_CNT); p.str(X10, X9, LV_LINE_START_CMD)
        p.ldr(X10, STATE, ST_LINK_CNT); p.str(X10, X9, LV_LINE_START_LINK)
        p.label(".dn")
        p.ret()

    # ==================================================================
    # _lay_match_css(tag=X0, out_props=X1)
    # ==================================================================
    with p.func("_lay_match_css"):
        p.prologue([X19, X20])
        p.ldr(X19, STATE, ST_PTR_SCRATCH); p.mov(X20, X1)
        p.add_imm(X9, X19, LAY_VARS)
        p.add_imm(X1, X19, LAY_CLASS_BUF); p.add_imm(X2, X19, LAY_ID_BUF)
        p.ldr(X3, X9, LV_RAW_ATTR_PTR); p.ldr(X4, X9, LV_RAW_ATTR_LEN); p.mov(X5, X20)
        p.bl("css_match_element")
        p.add_imm(X0, X19, LAY_STYLE_BUF); p.ldrb(W1, X0, 0); p.cbz(W1, ".dn")
        p.bl("strlen"); p.mov(X1, X0); p.add_imm(X0, X19, LAY_STYLE_BUF)
        p.mov(X2, X20); p.mov_imm(X3, 0); p.bl("css_apply_decl_block")
        p.label(".dn")
        p.epilogue([X19, X20])

    # ==================================================================
    # _lay_fi_ptr(depth=X0) -> X0: ptr to 512B FI slot (preserves X1..X8!)
    # ==================================================================
    with p.func("_lay_fi_ptr"):
        p.ldr(X9, STATE, ST_PTR_SCRATCH); p.mov_imm(X10, LAY_FLEX_ITEMS)
        p.add(X9, X9, X10); p.add(X0, X9, X0, "lsl", 9); p.ret()

    # ==================================================================
    # _lay_is_hflex(frame=X0) -> X0: 1 if horizontal flex/inline-flex or multi-col grid
    # ==================================================================
    with p.func("_lay_is_hflex"):
        p.ldr(W1, X0, SF_DISP)
        p.cmp_imm(W1, DISP_FLEX); p.beq(".chk_d")
        p.cmp_imm(W1, DISP_INLINE_FLEX); p.beq(".chk_d")
        p.cmp_imm(W1, DISP_GRID); p.bne(".no")
        p.ldrb(W2, X0, SF_GRID_COLS); p.cmp_imm(W2, 2); p.cset(X0, "hs"); p.ret()
        p.label(".chk_d")
        p.ldrb(W2, X0, SF_FLEX_DIR); p.cmp_imm(W2, 0); p.cset(X0, "eq"); p.ret()
        p.label(".no")
        p.mov_imm(X0, 0); p.ret()

    # ==================================================================
    # _lay_record_flex_child(pdepth=X0, cmd0=X1, lk0=X2, bx=X3, bw=X4, by=X5, bh=X6)
    # ==================================================================
    with p.func("_lay_record_flex_child"):
        p.prologue([X19])
        p.bl("_lay_fi_ptr")
        p.ldr(W9, X0, FI_CNT); p.cmp_imm(W9, FI_MAX_CH); p.bhs(".done")
        p.add_imm(W10, W9, 1); p.str(W10, X0, FI_CNT)
        p.add_imm(X11, X0, FI_ARR); p.add(X11, X11, X9, "lsl", 4)
        p.ldr(X12, STATE, ST_DRAW_CNT); p.ldr(X13, STATE, ST_LINK_CNT)
        p.strh(W1, X11, 0);  p.strh(W12, X11, 2)
        p.strh(W2, X11, 4);  p.strh(W13, X11, 6)
        p.strh(W3, X11, 8);  p.strh(W4, X11, 10)
        p.strh(W5, X11, 12); p.strh(W6, X11, 14)
        p.label(".done")
        p.epilogue([X19])

    # ==================================================================
    # _lay_finalize_hflex(frame=X0, depth=X1) -> X0: row_h
    # ==================================================================
    with p.func("_lay_finalize_hflex"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)
        p.mov(X19, X0); p.mov(X0, X1); p.bl("_lay_fi_ptr"); p.mov(X20, X0)
        p.ldr(W21, X20, FI_CNT); p.cbz(X21, ".zero")

        p.ldrsw(X22, X20, FI_ROW_Y); p.ldrsw(X9, X20, FI_MAX_Y); p.sub(X23, X9, X22)
        p.ldrh(W10, X19, SF_MIN_H); p.ldrh(W11, X19, SF_PAD_Y); p.lsl_imm(W11, W11, 1)
        p.subs(X10, X10, X11); p.csel(X10, XZR, X10, "lt")
        p.cmp(X10, X23); p.csel(X23, X10, X23, "gt")

        p.mov_imm(X24, 0); p.mov_imm(X25, 1); p.mov_imm(X9, 0); p.add_imm(X10, X20, FI_ARR)
        p.label(".sum_lp")
        p.cmp(X9, X21); p.bhs(".sum_done")
        p.add(X11, X10, X9, "lsl", 4); p.ldrsh(X12, X11, 10); p.ldrsh(X13, X11, 12)
        p.add(X24, X24, X12); p.cmp(X13, X22); p.beq(".sum_n"); p.mov_imm(X25, 0)
        p.label(".sum_n")
        p.add_imm(X9, X9, 1); p.b(".sum_lp")

        p.label(".sum_done")
        p.ldrb(W0, X19, SF_IS_INL_BOX); p.cmp_imm(W0, 1); p.bne(".cf"); p.mov_imm(X25, 0)
        p.label(".cf")
        p.ldrsw(X26, X19, SF_LEFT_X); p.ldrsw(X9, X19, SF_RIGHT_X)
        p.sub(X9, X9, X26); p.subs(X27, X9, X24); p.csel(X27, XZR, X27, "lt")

        p.stp(XZR, XZR, SP, 0)         # [SP+0]=sum_prev_w, [SP+8]=i
        p.label(".sh_lp")
        p.ldr(X9, SP, 8); p.cmp(X9, X21); p.bhs(".ret_h")
        p.add_imm(X10, X20, FI_ARR); p.add(X10, X10, X9, "lsl", 4)
        p.ldrh(W0, X10, 0);  p.ldrh(W1, X10, 2)
        p.ldrh(W2, X10, 4);  p.ldrh(W3, X10, 6)
        p.ldrsh(X11, X10, 8); p.ldrsh(X12, X10, 10)
        p.ldrsh(X13, X10, 12); p.ldrsh(X14, X10, 14); p.str(X12, SP, 16)

        p.mov_imm(X4, 0); p.cbz(X25, ".calc_dy")
        p.ldrb(W15, X19, SF_JUSTIFY); p.cbz(W15, ".calc_dy")
        p.ldrh(W6, X19, SF_GAP); p.ldr(X7, SP, 0)
        p.cmp_imm(W15, 2); p.bne(".j_ce")
        p.cmp_imm(X21, 2); p.blo(".calc_dy")
        p.mul(X8, X9, X27); p.sub_imm(X6, X21, 1); p.udiv(X8, X8, X6)
        p.add(X8, X8, X7); p.add(X8, X8, X26); p.sub(X4, X8, X11); p.b(".calc_dy")

        p.label(".j_ce")
        p.sub_imm(X8, X21, 1); p.mul(X8, X8, X6)
        p.subs(X8, X27, X8); p.csel(X8, XZR, X8, "lt")
        p.cmp_imm(W15, 1); p.bne(".j_end"); p.lsr_imm(X8, X8, 1)
        p.label(".j_end")
        p.mul(X6, X9, X6); p.add(X8, X8, X26); p.add(X8, X8, X7); p.add(X8, X8, X6); p.sub(X4, X8, X11)

        p.label(".calc_dy")
        p.mov_imm(X5, 0); p.cmp(X13, X22); p.bne(".do_sh")
        p.ldrb(W15, X19, SF_ALIGN_IT); p.cbz(W15, ".do_sh")
        p.subs(X5, X23, X14); p.csel(X5, XZR, X5, "lt")
        p.cmp_imm(W15, 1); p.bne(".do_sh"); p.lsr_imm(X5, X5, 1)

        p.label(".do_sh")
        p.bl("_lay_shift_range")
        p.ldp(X7, X9, SP, 0); p.ldr(X12, SP, 16)
        p.add(X7, X7, X12); p.add_imm(X9, X9, 1); p.stp(X7, X9, SP, 0); p.b(".sh_lp")

        p.label(".ret_h")
        p.mov(X0, X23); p.b(".done")
        p.label(".zero")
        p.mov_imm(X0, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)

    # ==================================================================
    # decode_entity(ptr=X0, end=X1) -> X0: ASCII char, X1: bytes consumed
    # ==================================================================
    with p.func("decode_entity"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0); p.mov(X20, X1); p.add_imm(X21, X19, 1)
        p.mov(X22, X21); p.mov_imm(X2, 0)
        p.label(".find_sc")
        p.cmp(X22, X20); p.bhs(".literal_amp"); p.cmp_imm(X2, 10); p.bhs(".literal_amp")
        p.ldrb(W0, X22, 0); p.cmp_imm(W0, ord(";")); p.beq(".got_sc")
        p.add_imm(X22, X22, 1); p.add_imm(X2, X2, 1); p.b(".find_sc")

        p.label(".got_sc")
        p.sub(X22, X22, X21); p.cbz(X22, ".literal_amp")
        p.ldrb(W0, X21, 0); p.cmp_imm(W0, ord("#")); p.bne(".named")
        p.cmp_imm(X22, 2); p.blo(".literal_amp")
        p.ldrb(W0, X21, 1); p.orr_imm(W0, W0, 0x20); p.cmp_imm(W0, ord("x")); p.bne(".dec_num")
        p.add_imm(X0, X21, 2); p.sub_imm(X1, X22, 2); p.bl("parse_hex_u64"); p.b(".num_clamp")
        p.label(".dec_num")
        p.add_imm(X0, X21, 1); p.sub_imm(X1, X22, 1); p.bl("atoi_u64")
        p.label(".num_clamp")
        p.cmp_imm(X0, 0xA0); p.beq(".sp_fb")
        p.sub_imm(X1, X0, 0x2000)
        p.cmp_imm(X1, 0x13); p.blo(".nc2"); p.cmp_imm(X1, 0x15); p.bhi(".nc2")
        p.mov_imm(X0, ord("-")); p.b(".ok_ent")
        p.label(".nc2")
        p.cmp_imm(X1, 0x18); p.blo(".nc3"); p.cmp_imm(X1, 0x1B); p.bhi(".nc3")
        p.mov_imm(X0, ord("'")); p.b(".ok_ent")
        p.label(".nc3")
        p.cmp_imm(X1, 0x1C); p.blo(".nc4"); p.cmp_imm(X1, 0x1F); p.bhi(".nc4")
        p.mov_imm(X0, ord('"')); p.b(".ok_ent")
        p.label(".nc4")
        p.cmp_imm(X1, 0x22); p.bne(".nc5"); p.mov_imm(X0, ord("*")); p.b(".ok_ent")
        p.label(".nc5")
        p.cmp_imm(X0, 32); p.blo(".sp_fb"); p.cmp_imm(X0, 126); p.bls(".ok_ent")
        p.label(".sp_fb")
        p.mov_imm(X0, ord(" ")); p.b(".ok_ent")

        p.label(".named")
        p.adr(X9, lbl_ent_tbl)
        p.label(".ne_lp")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".literal_amp")
        p.cmp(X22, X10); p.bne(".ne_nx")
        p.mov(X0, X21); p.add_imm(X1, X9, 2); p.mov(X2, X10); p.bl("memcasecmp")
        p.cbnz(X0, ".ne_nx"); p.ldrb(W0, X9, 1); p.b(".ok_ent")
        p.label(".ne_nx")
        p.add(X9, X9, X10); p.add_imm(X9, X9, 2); p.b(".ne_lp")

        p.label(".literal_amp")
        p.mov_imm(X0, ord("&")); p.mov_imm(X1, 1); p.b(".done")
        p.label(".ok_ent")
        p.add_imm(X1, X22, 2)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # emit_draw_cmd(type=W0, x=W1, y=W2, w=W3, h=W4, fg=W5, bg=W6) -> X0: idx (-1 full), X1: cmd_ptr
    # ==================================================================
    with p.func("emit_draw_cmd"):
        p.ldr(X9, STATE, ST_DRAW_CNT)
        p.mov_imm(X10, CAP_DRAW_CMDS); p.cmp(X9, X10); p.bhs(".full")
        p.add_imm(X11, X9, 1); p.str(X11, STATE, ST_DRAW_CNT)
        p.ldr(X12, STATE, ST_PTR_DRAW_CMDS); p.add(X12, X12, X9, "lsl", 6)
        p.str(W0, X12, CMD_OFF_TYPE); p.str(WZR, X12, CMD_OFF_FLAGS)
        p.str(W1, X12, CMD_OFF_X);    p.str(W2, X12, CMD_OFF_Y)
        p.str(W3, X12, CMD_OFF_W);    p.str(W4, X12, CMD_OFF_H)
        p.str(W5, X12, CMD_OFF_FG);   p.str(W6, X12, CMD_OFF_BG)
        p.str(XZR, X12, CMD_OFF_PTR); p.str(WZR, X12, CMD_OFF_LEN)
        p.mov_imm(W13, 8);  p.str(W13, X12, CMD_OFF_CHARW)
        p.mov_imm(W13, -1); p.str(W13, X12, CMD_OFF_LINKIDX)
        p.str(WZR, X12, CMD_OFF_EXTRA)
        p.mov(X0, X9); p.mov(X1, X12); p.ret()
        p.label(".full")
        p.mov_imm(X0, -1); p.mov_imm(X1, 0); p.ret()

    # ==================================================================
    # _lay_top_frame() -> X0: pointer to current top StyleFrame
    # ==================================================================
    with p.func("_lay_top_frame"):
        p.ldr(X1, STATE, ST_PTR_SCRATCH); p.add_imm(X2, X1, LAY_VARS)
        p.ldr(X3, X2, LV_DEPTH); p.mov_imm(X4, SF_SIZE); p.mul(X3, X3, X4)
        p.add_imm(X0, X1, LAY_STACK_BASE); p.add(X0, X0, X3); p.ret()

    # ==================================================================
    # _lay_newline(extra_y=X0)
    # ==================================================================
    with p.func("_lay_newline"):
        p.prologue([X19, X20, X21])
        p.mov(X19, X0); p.bl("_lay_top_frame"); p.mov(X20, X0)
        p.ldr(X21, STATE, ST_PTR_SCRATCH); p.add_imm(X21, X21, LAY_VARS)

        p.ldr(X1, X21, LV_AT_LINE_START); p.cbnz(X1, ".only_extra")
        p.ldrb(W2, X20, SF_ALIGN); p.cbz(W2, ".adv_y")
        p.ldrb(W3, X20, SF_IS_INL_BOX); p.cmp_imm(W3, 1); p.beq(".adv_y")
        p.ldrsw(X3, X20, SF_RIGHT_X); p.ldr(X4, X21, LV_CUR_X)
        p.subs(X4, X3, X4); p.ble(".adv_y")
        p.cmp_imm(W2, 1); p.bne(".al_sh"); p.lsr_imm(X4, X4, 1)
        p.label(".al_sh")
        p.ldr(X0, X21, LV_LINE_START_CMD);  p.ldr(X1, STATE, ST_DRAW_CNT)
        p.ldr(X2, X21, LV_LINE_START_LINK); p.ldr(X3, STATE, ST_LINK_CNT)
        p.mov_imm(X5, 0); p.bl("_lay_shift_range")

        p.label(".adv_y")
        p.ldr(X2, X21, LV_LINE_H)
        p.ldr(W3, X20, SF_CHARW); p.lsl_imm(X3, X3, 1); p.add_imm(X3, X3, 4)
        p.cmp(X2, X3); p.csel(X2, X2, X3, "gt")
        p.ldr(X4, X21, LV_CUR_Y); p.add(X4, X4, X2); p.str(X4, X21, LV_CUR_Y)

        p.label(".only_extra")
        p.ldr(X1, X21, LV_CUR_Y); p.add(X1, X1, X19)
        p.str(XZR, X21, LV_NEED_SPACE)
        p.ldrsw(X0, X20, SF_LEFT_X); p.mov_imm(X2, 0); p.bl("_lay_reset_cur")
        p.epilogue([X19, X20, X21])

    # ==================================================================
    # _lay_emit_word(ptr=X0, len=X1, force_space=X2)
    # ==================================================================
    with p.func("_lay_emit_word"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.cbz(X20, ".done")
        p.bl("_lay_top_frame"); p.mov(X22, X0)
        p.ldr(X23, STATE, ST_PTR_SCRATCH); p.add_imm(X23, X23, LAY_VARS)
        p.ldr(W24, X22, SF_CHARW); p.lsl_imm(X25, X24, 1)

        p.ldr(X9, X23, LV_AT_LINE_START); p.cbz(X9, ".calc_w"); p.mov_imm(X21, 0)
        p.label(".calc_w")
        p.mov(X0, X19); p.mov(X1, X20); p.mov(X2, X24); p.ldr(W3, X22, SF_FLAGS)
        p.bl("text_measure_px"); p.str(X0, SP, 0); p.mov(X26, X0)
        p.mov_imm(X0, ord(" ")); p.mov(X1, X24); p.ldr(W2, X22, SF_FLAGS); p.bl("font_char_adv")
        p.str(X0, SP, 8); p.cbz(X21, ".chk_wrap"); p.add(X26, X26, X0)

        p.label(".chk_wrap")
        p.ldr(X9, X23, LV_CUR_X); p.ldrsw(X10, X22, SF_RIGHT_X)
        p.add(X11, X9, X26); p.cmp(X11, X10); p.ble(".fits_line")
        p.ldr(X12, X23, LV_AT_LINE_START); p.cbnz(X12, ".fits_line")
        p.mov_imm(X0, 0); p.bl("_lay_newline"); p.mov_imm(X21, 0); p.ldr(X26, SP, 0)

        p.label(".fits_line")
        p.ldr(X9, STATE, ST_TEXT_POOL_POS); p.add(X10, X9, X20); p.add(X10, X10, X21)
        p.mov_imm(X11, CAP_TEXT_POOL); p.cmp(X10, X11); p.bhs(".done")

        p.ldr(X27, X23, LV_LINE_CMD_IDX); p.cmp_imm(X27, 0); p.blt(".new_cmd")
        p.ldr(W0, X22, SF_COLOR); p.ldr(X1, X23, LV_LINE_FG); p.cmp(X0, X1); p.bne(".new_cmd")
        p.ldr(W0, X22, SF_FLAGS); p.ldr(X1, X23, LV_LINE_FLAGS); p.cmp(X0, X1); p.bne(".new_cmd")
        p.ldr(X1, X23, LV_LINE_CHARW); p.cmp(X24, X1); p.bne(".new_cmd")
        p.ldrb(W0, X22, SF_LINK_ACTIVE); p.ldr(X1, X23, LV_LINE_LINK)
        p.cbz(W0, ".chk_nl"); p.cmp_imm(X1, 0); p.blt(".new_cmd"); p.b(".do_merge")
        p.label(".chk_nl")
        p.cmp_imm(X1, 0); p.bge(".new_cmd")

        p.label(".do_merge")
        p.ldr(X10, STATE, ST_PTR_TEXT_POOL); p.ldr(X11, STATE, ST_TEXT_POOL_POS); p.add(X10, X10, X11)
        p.cbz(X21, ".m_cpy")
        p.mov_imm(W0, ord(" ")); p.strb_post(W0, X10, 1); p.add_imm(X11, X11, 1)
        p.label(".m_cpy")
        p.mov(X0, X10); p.mov(X1, X19); p.mov(X2, X20); p.bl("memcpy")
        p.add(X11, X11, X20); p.str(X11, STATE, ST_TEXT_POOL_POS)
        p.ldr(X12, STATE, ST_PTR_DRAW_CMDS); p.add(X12, X12, X27, "lsl", 6)
        p.ldr(W0, X12, CMD_OFF_LEN); p.add(W0, W0, W20); p.add(W0, W0, W21); p.str(W0, X12, CMD_OFF_LEN)
        p.ldr(W1, X12, CMD_OFF_W);   p.add(W1, W1, W26); p.str(W1, X12, CMD_OFF_W)
        p.ldr(X13, X23, LV_LINE_LINK); p.cmp_imm(X13, 0); p.blt(".adv_cursor")
        p.ldr(X14, STATE, ST_PTR_LINKS); p.add(X14, X14, X13, "lsl", 8); p.str(W1, X14, LINK_OFF_W)
        p.b(".adv_cursor")

        p.label(".new_cmd")
        p.cbz(X21, ".nc_nosp")
        p.ldr(X9, X23, LV_CUR_X); p.ldr(X10, SP, 8); p.add(X9, X9, X10); p.str(X9, X23, LV_CUR_X)
        p.ldr(X26, SP, 0)
        p.label(".nc_nosp")
        p.ldr(X10, STATE, ST_PTR_TEXT_POOL); p.ldr(X11, STATE, ST_TEXT_POOL_POS); p.add(X27, X10, X11)
        p.mov(X0, X27); p.mov(X1, X19); p.mov(X2, X20); p.bl("memcpy")
        p.ldr(X11, STATE, ST_TEXT_POOL_POS); p.add(X11, X11, X20); p.str(X11, STATE, ST_TEXT_POOL_POS)

        p.mov_imm(X14, -1)
        p.ldrb(W0, X22, SF_LINK_ACTIVE); p.cbz(W0, ".emit_tcmd")
        p.ldr(X15, STATE, ST_LINK_CNT); p.mov_imm(X0, CAP_LINKS); p.cmp(X15, X0); p.bhs(".emit_tcmd")
        p.mov(X14, X15); p.add_imm(X0, X15, 1); p.str(X0, STATE, ST_LINK_CNT)
        p.ldr(X0, STATE, ST_PTR_LINKS); p.add(X0, X0, X14, "lsl", 8)
        p.ldr(X1, X23, LV_CUR_X); p.str(W1, X0, LINK_OFF_X)
        p.ldr(X1, X23, LV_CUR_Y); p.str(W1, X0, LINK_OFF_Y)
        p.str(W26, X0, LINK_OFF_W); p.str(W25, X0, LINK_OFF_H)
        p.add_imm(X0, X0, LINK_OFF_HREF)
        p.ldr(X1, STATE, ST_PTR_SCRATCH); p.add_imm(X1, X1, LAY_ACTIVE_HREF)
        p.mov_imm(X2, 238); p.str(X14, SP, 16); p.bl("memcpy"); p.ldr(X14, SP, 16)
        p.ldr(X0, STATE, ST_PTR_LINKS); p.add(X0, X0, X14, "lsl", 8); p.strb(WZR, X0, LINK_OFF_HREF + 238)

        p.label(".emit_tcmd")
        p.str(X14, SP, 16)
        p.mov_imm(W0, CMD_TEXT); p.ldr(X1, X23, LV_CUR_X); p.ldr(X2, X23, LV_CUR_Y)
        p.mov(W3, W26); p.mov(W4, W25); p.ldr(W5, X22, SF_COLOR); p.mov_imm(W6, COLOR_NONE)
        p.ldr(W7, X22, SF_FLAGS); p.tst_imm(W7, FLG_CODE); p.beq(".t_nobg")
        p.ldr(X8, X23, LV_IS_LIGHT_PG)
        p.mov_imm(W6, 0x1E293B); p.mov_imm(W9, 0xE2E8F0); p.cmp_imm(X8, 0); p.csel(W6, W9, W6, "ne")
        p.label(".t_nobg")
        p.bl("emit_draw_cmd")
        p.ldr(X14, SP, 16); p.cmp_imm(X0, 0); p.blt(".done")
        p.ldr(W2, X22, SF_FLAGS); p.str(W2, X1, CMD_OFF_FLAGS)
        p.str(X27, X1, CMD_OFF_PTR); p.str(W20, X1, CMD_OFF_LEN)
        p.str(W24, X1, CMD_OFF_CHARW); p.str(W14, X1, CMD_OFF_LINKIDX)
        p.str(X0, X23, LV_LINE_CMD_IDX)
        p.ldr(W2, X22, SF_COLOR); p.str(W2, X23, LV_LINE_FG)
        p.ldr(W2, X22, SF_FLAGS); p.str(W2, X23, LV_LINE_FLAGS)
        p.str(X24, X23, LV_LINE_CHARW); p.str(X14, X23, LV_LINE_LINK)

        p.label(".adv_cursor")
        p.ldr(X9, X23, LV_CUR_X); p.add(X9, X9, X26); p.str(X9, X23, LV_CUR_X)
        p.str(XZR, X23, LV_AT_LINE_START)
        p.ldr(X0, X23, LV_DEPTH); p.bl("_lay_fi_ptr")
        p.ldr(X9, X23, LV_CUR_X); p.ldrsw(X10, X0, FI_MAX_X)
        p.cmp(X9, X10); p.csel(X10, X9, X10, "gt"); p.str(W10, X0, FI_MAX_X)
        p.add_imm(X10, X25, 4); p.ldr(X11, X23, LV_LINE_H)
        p.cmp(X10, X11); p.csel(X11, X10, X11, "gt"); p.str(X11, X23, LV_LINE_H)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=32)

    # ==================================================================
    # _lay_process_text(ptr=X0, end=X1)
    # ==================================================================
    with p.func("_lay_process_text"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0); p.mov(X20, X1)
        p.ldr(X21, STATE, ST_PTR_SCRATCH); p.add_imm(X21, X21, LAY_VARS)

        p.ldr(X0, X21, LV_IN_TITLE); p.cbz(X0, ".chk_hidden")
        p.ldr(X22, STATE, ST_PTR_TITLE); p.ldr(X23, STATE, ST_TITLE_LEN)
        p.label(".tloop")
        p.cmp(X19, X20); p.bhs(".tdone"); p.cmp_imm(X23, 240); p.bhs(".tdone")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord("&")); p.bne(".t_raw")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("decode_entity"); p.add(X19, X19, X1); p.b(".t_st")
        p.label(".t_raw")
        p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, 32); p.bhs(".t_hi"); p.mov_imm(W0, ord(" ")); p.b(".t_st")
        p.label(".t_hi")
        p.cmp_imm(W0, 126); p.bls(".t_st")
        p.cmp_imm(W0, 0xC2); p.bne(".t_e2")
        p.cmp(X19, X20); p.bhs(".tloop"); p.ldrb_post(W1, X19, 1)
        p.cmp_imm(W1, 0xA0); p.bne(".t_b7"); p.mov_imm(W0, ord(" ")); p.b(".t_st")
        p.label(".t_b7")
        p.cmp_imm(W1, 0xB7); p.bne(".tloop"); p.mov_imm(W0, ord("-")); p.b(".t_st")
        p.label(".t_e2")
        p.cmp_imm(W0, 0xE2); p.bne(".tloop")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".tloop")
        p.ldrb(W1, X19, 0); p.ldrb(W2, X19, 1); p.add_imm(X19, X19, 2)
        p.cmp_imm(W1, 0x80); p.bne(".tloop")
        p.cmp_imm(W2, 0x93); p.blo(".tloop"); p.cmp_imm(W2, 0x95); p.bhi(".tloop")
        p.mov_imm(W0, ord("-"))
        p.label(".t_st")
        p.strb_reg(W0, X22, X23); p.add_imm(X23, X23, 1); p.b(".tloop")
        p.label(".tdone")
        p.strb_reg(WZR, X22, X23); p.str(X23, STATE, ST_TITLE_LEN); p.b(".done")

        p.label(".chk_hidden")
        p.ldr(X0, X21, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".done")
        p.ldr(X0, X21, LV_IN_STYLE); p.cbnz(X0, ".done")
        p.bl("_lay_top_frame"); p.mov(X22, X0)
        p.ldr(X23, STATE, ST_PTR_SCRATCH); p.add_imm(X23, X23, LAY_WORD_BUF)
        p.mov_imm(X24, 0)
        p.ldr(W0, X22, SF_FLAGS); p.tst_imm(W0, FLG_PRE); p.beq(".normal_loop")

        p.label(".pre_loop")
        p.cmp(X19, X20); p.bhs(".pre_flush")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord("\r")); p.bne(".pre_nl")
        p.add_imm(X19, X19, 1); p.b(".pre_loop")
        p.label(".pre_nl")
        p.cmp_imm(W0, ord("\n")); p.bne(".pre_ch"); p.add_imm(X19, X19, 1)
        p.cbz(X24, ".pre_dnl")
        p.mov(X0, X23); p.mov(X1, X24); p.mov_imm(X2, 0); p.bl("_lay_emit_word"); p.mov_imm(X24, 0)
        p.label(".pre_dnl")
        p.str(XZR, X21, LV_AT_LINE_START); p.mov_imm(X0, 0); p.bl("_lay_newline"); p.b(".pre_loop")
        p.label(".pre_ch")
        p.cmp_imm(W0, ord("&")); p.bne(".pre_raw")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("decode_entity"); p.add(X19, X19, X1); p.b(".pre_put")
        p.label(".pre_raw")
        p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("\t")); p.bne(".pre_asc"); p.mov_imm(W0, ord(" "))
        p.label(".pre_asc")
        p.cmp_imm(W0, 32); p.blo(".pre_loop"); p.cmp_imm(W0, 126); p.bhi(".pre_loop")
        p.label(".pre_put")
        p.cmp_imm(X24, 145); p.blo(".pre_st")
        p.mov(W25, W0); p.mov(X0, X23); p.mov(X1, X24); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.str(XZR, X21, LV_AT_LINE_START); p.mov_imm(X0, 0); p.bl("_lay_newline")
        p.mov_imm(X24, 0); p.mov(W0, W25)
        p.label(".pre_st")
        p.strb_reg(W0, X23, X24); p.add_imm(X24, X24, 1); p.b(".pre_loop")
        p.label(".pre_flush")
        p.cbz(X24, ".done")
        p.mov(X0, X23); p.mov(X1, X24); p.mov_imm(X2, 0); p.bl("_lay_emit_word"); p.b(".done")

        p.label(".normal_loop")
        p.cmp(X19, X20); p.bhs(".norm_end")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord(" ")); p.bhi(".not_ws")
        p.add_imm(X19, X19, 1); p.b(".flush_sp")

        p.label(".not_ws")
        p.cmp_imm(W0, ord("&")); p.bne(".try_utf8")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("decode_entity"); p.add(X19, X19, X1)
        p.cmp_imm(W0, ord(" ")); p.bne(".put_ch")
        p.label(".flush_sp")
        p.cbz(X24, ".mark_sp")
        p.mov(X0, X23); p.mov(X1, X24); p.ldr(X2, X21, LV_NEED_SPACE); p.bl("_lay_emit_word")
        p.mov_imm(X24, 0)
        p.label(".mark_sp")
        p.mov_imm(X0, 1); p.str(X0, X21, LV_NEED_SPACE); p.b(".normal_loop")

        p.label(".try_utf8")
        p.add_imm(X19, X19, 1); p.cmp_imm(W0, 127); p.blo(".put_ch")
        p.cmp_imm(W0, 0xC2); p.bne(".u_e2")
        p.cmp(X19, X20); p.bhs(".normal_loop"); p.ldrb_post(W1, X19, 1)
        p.cmp_imm(W1, 0xA0); p.beq(".mark_sp")
        p.cmp_imm(W1, 0xB7); p.bne(".normal_loop"); p.mov_imm(W0, ord("*")); p.b(".put_ch")
        p.label(".u_e2")
        p.cmp_imm(W0, 0xE2); p.bne(".normal_loop")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".normal_loop")
        p.ldrb(W1, X19, 0); p.ldrb(W2, X19, 1); p.add_imm(X19, X19, 2)
        p.cmp_imm(W1, 0x86); p.bne(".u_80")
        p.cmp_imm(W2, 0x92); p.bne(".normal_loop"); p.mov_imm(W0, ord(">")); p.b(".put_ch")
        p.label(".u_80")
        p.cmp_imm(W1, 0x80); p.bne(".normal_loop")
        p.cmp_imm(W2, 0x93); p.blo(".u_q"); p.cmp_imm(W2, 0x95); p.bhi(".u_q")
        p.mov_imm(W0, ord("-")); p.b(".put_ch")
        p.label(".u_q")
        p.cmp_imm(W2, 0x98); p.blo(".u_dq"); p.cmp_imm(W2, 0x9B); p.bhi(".u_dq")
        p.mov_imm(W0, ord("'")); p.b(".put_ch")
        p.label(".u_dq")
        p.cmp_imm(W2, 0x9C); p.blo(".u_bul"); p.cmp_imm(W2, 0x9F); p.bhi(".u_bul")
        p.mov_imm(W0, ord('"')); p.b(".put_ch")
        p.label(".u_bul")
        p.cmp_imm(W2, 0xA2); p.bne(".normal_loop"); p.mov_imm(W0, ord("*"))

        p.label(".put_ch")
        p.ldr(W1, X22, SF_FLAGS)
        p.tst_imm(W1, FLG_UPPER); p.beq(".chk_lo_xf")
        p.sub_imm(W2, W0, ord("a")); p.cmp_imm(W2, 25); p.bhi(".xf_done")
        p.sub_imm(W0, W0, 32); p.b(".xf_done")
        p.label(".chk_lo_xf")
        p.tst_imm(W1, FLG_LOWER); p.beq(".xf_done")
        p.sub_imm(W2, W0, ord("A")); p.cmp_imm(W2, 25); p.bhi(".xf_done")
        p.add_imm(W0, W0, 32)
        p.label(".xf_done")

        p.cmp_imm(X24, 60); p.blo(".p_st")
        p.mov(W25, W0); p.mov(X0, X23); p.mov(X1, X24); p.ldr(X2, X21, LV_NEED_SPACE); p.bl("_lay_emit_word")
        p.str(XZR, X21, LV_NEED_SPACE); p.mov_imm(X24, 0); p.mov(W0, W25)
        p.label(".p_st")
        p.strb_reg(W0, X23, X24); p.add_imm(X24, X24, 1); p.b(".normal_loop")

        p.label(".norm_end")
        p.cbz(X24, ".done")
        p.mov(X0, X23); p.mov(X1, X24); p.ldr(X2, X21, LV_NEED_SPACE); p.bl("_lay_emit_word")
        p.str(XZR, X21, LV_NEED_SPACE)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # _copy_zstr(dst=X0, src=X1, cap=X2): copies up to cap bytes + NUL terminator!
    # ==================================================================
    with p.func("_copy_zstr"):
        p.prologue([X19, X20])
        p.mov(X19, X0); p.mov(X20, X2); p.bl("memcpy"); p.strb_reg(WZR, X19, X20)
        p.epilogue([X19, X20])

    # ==================================================================
    # _tag_is_x19(lbl=X1) -> X0: strcmp(X19, X1)
    # ==================================================================
    with p.func("_tag_is_x19"):
        p.mov(X0, X19); p.b("strcmp")

    # ==================================================================
    # _lay_handle_open_tag(tag_ptr=X0, attr_ptr=X1, attr_end=X2, self_closing=X3)
    # ==================================================================
    with p.func("_lay_handle_open_tag"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.ldr(X23, STATE, ST_PTR_SCRATCH); p.add_imm(X24, X23, LAY_VARS)
        p.str(X20, X24, LV_RAW_ATTR_PTR); p.sub(X0, X21, X20); p.str(X0, X24, LV_RAW_ATTR_LEN)

        # Clear all 16 per-tag attribute buffers using lbl_attr_tbl!
        p.adr(X9, lbl_attr_tbl)
        p.label(".clr_a")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".clr_ad")
        p.ldrb(W0, X9, 1); p.ldrb(W1, X9, 2); p.orr(W0, W0, W1, "lsl", 8)
        p.strb_reg(WZR, X23, X0); p.add(X9, X9, X10); p.add_imm(X9, X9, 5); p.b(".clr_a")
        p.label(".clr_ad")
        p.str(XZR, X24, LV_SRC_PTR); p.str(XZR, X24, LV_SRC_LEN)

        # ---- Parse HTML attributes ----
        p.label(".attr_loop")
        p.cmp(X20, X21); p.bhs(".attrs_done"); p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(" ")); p.bls(".a_skip"); p.cmp_imm(W0, ord("/")); p.bne(".a_name")
        p.label(".a_skip")
        p.add_imm(X20, X20, 1); p.b(".attr_loop")

        p.label(".a_name")
        p.mov(X25, X20)
        p.label(".an_lp")
        p.cmp(X20, X21); p.bhs(".attrs_done"); p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord("=")); p.beq(".a_eq")
        p.cmp_imm(W0, ord(" ")); p.bls(".a_nv"); p.cmp_imm(W0, ord("/")); p.beq(".a_nv")
        p.add_imm(X20, X20, 1); p.b(".an_lp")

        p.label(".a_nv")
        p.sub(X26, X20, X25)
        p.label(".anv_sp")
        p.cmp(X20, X21); p.bhs(".attrs_done"); p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(" ")); p.bhi(".anv_c"); p.add_imm(X20, X20, 1); p.b(".anv_sp")
        p.label(".anv_c")
        p.cmp_imm(W0, ord("=")); p.bne(".attr_loop"); p.b(".a_aeq")

        p.label(".a_eq")
        p.sub(X26, X20, X25)
        p.label(".a_aeq")
        p.add_imm(X20, X20, 1)
        p.label(".av_sp")
        p.cmp(X20, X21); p.bhs(".attrs_done"); p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(" ")); p.bhi(".av_q"); p.add_imm(X20, X20, 1); p.b(".av_sp")

        p.label(".av_q")
        p.mov_imm(W27, 0)
        p.cmp_imm(W0, ord('"')); p.beq(".av_qs"); p.cmp_imm(W0, ord("'")); p.bne(".av_st")
        p.label(".av_qs")
        p.mov(W27, W0); p.add_imm(X20, X20, 1)
        p.label(".av_st")
        p.mov(X9, X20)
        p.label(".av_e")
        p.cmp(X20, X21); p.bhs(".av_g"); p.ldrb(W0, X20, 0)
        p.cbz(W27, ".av_uq"); p.cmp(W0, W27); p.beq(".av_gq")
        p.add_imm(X20, X20, 1); p.b(".av_e")
        p.label(".av_uq")
        p.cmp_imm(W0, ord(" ")); p.bls(".av_g"); p.add_imm(X20, X20, 1); p.b(".av_e")
        p.label(".av_gq")
        p.sub(X10, X20, X9); p.add_imm(X20, X20, 1); p.b(".av_disp")
        p.label(".av_g")
        p.sub(X10, X20, X9)

        p.label(".av_disp")
        p.stp(X9, X10, SP, 0); p.adr(X9, lbl_attr_tbl)
        p.label(".ad_lp")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".attr_loop"); p.cmp(X26, X10); p.bne(".ad_nx")
        p.stp(X9, X10, SP, 16)
        p.mov(X0, X25); p.add_imm(X1, X9, 5); p.mov(X2, X10); p.bl("memcasecmp")
        p.ldp(X9, X10, SP, 16); p.cbnz(X0, ".ad_nx")
        p.ldrb(W0, X9, 1); p.ldrb(W1, X9, 2); p.orr(W0, W0, W1, "lsl", 8)
        p.ldrb(W3, X9, 3); p.ldrb(W4, X9, 4); p.orr(W3, W3, W4, "lsl", 8)
        p.mov_imm(W1, LAY_SRC_BUF); p.cmp(W0, W1); p.bne(".attr_cpy")
        p.ldp(X1, X2, SP, 0); p.str(X1, X24, LV_SRC_PTR); p.str(X2, X24, LV_SRC_LEN)
        p.label(".attr_cpy")
        p.add(X0, X23, X0); p.ldp(X1, X2, SP, 0); p.cmp(X2, X3); p.csel(X2, X3, X2, "hi")
        p.bl("_copy_zstr"); p.b(".attr_loop")
        p.label(".ad_nx")
        p.add(X9, X9, X10); p.add_imm(X9, X9, 5); p.b(".ad_lp")

        p.label(".attrs_done")

        def is_tag(tlbl: str, jump_to: str) -> None:
            p.adr(X1, tlbl); p.bl("_tag_is_x19"); p.cbz(X0, jump_to)

        is_tag(t_title,  ".tag_title")
        is_tag(t_style,  ".tag_style")
        is_tag(t_link,   ".tag_link")
        if has_js:
            is_tag(t_script, ".tag_script")
        is_tag(t_br,     ".tag_br")
        is_tag(t_hr,     ".tag_hr")
        is_tag(t_img,    ".tag_img")
        is_tag(t_form,   ".tag_form")
        is_tag(t_input,  ".tag_input")
        p.mov(X0, X19); p.adr(X1, lbl_void_tags); p.bl("_in_tag_list"); p.cbnz(X0, ".done")
        p.b(".push_element")

        # <link rel="stylesheet" href="...">
        p.label(".tag_link")
        p.add_imm(X0, X23, LAY_REL_BUF); p.ldrb(W1, X0, 0); p.cbz(W1, ".done")
        p.bl("strlen"); p.mov(X1, X0); p.add_imm(X0, X23, LAY_REL_BUF)
        p.adr(X2, s_stylesheet); p.mov_imm(X3, 10); p.bl("_css_find_ci"); p.cbz(X0, ".done")
        p.add_imm(X0, X23, LAY_HREF_BUF); p.ldrb(W1, X0, 0); p.cbz(W1, ".done")
        p.bl("css_fetch_external"); p.b(".done")

        p.label(".tag_title")
        p.ldr(X0, STATE, ST_TITLE_LEN); p.cbnz(X0, ".done")
        p.mov_imm(X0, 1); p.str(X0, X24, LV_IN_TITLE); p.b(".done")

        p.label(".tag_style")
        p.mov_imm(X0, 1); p.str(X0, X24, LV_IN_STYLE); p.b(".done")

        if has_js:
            p.label(".tag_script")
            p.ldr(X0, X24, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".push_element")
            p.ldrb(W1, X23, LAY_SRC_BUF); p.cbnz(W1, ".push_element")
            p.mov_imm(X0, 1); p.str(X0, X24, LV_IN_SCRIPT); p.b(".done")

        p.label(".tag_br")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".done")
        p.str(XZR, X24, LV_AT_LINE_START); p.mov_imm(X0, 0); p.bl("_lay_newline"); p.b(".done")

        p.label(".tag_hr")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".done")
        p.mov_imm(X0, 8); p.bl("_lay_newline"); p.bl("_lay_top_frame"); p.mov(X25, X0)
        p.mov_imm(W0, CMD_HR_LINE); p.ldrsw(X1, X25, SF_LEFT_X); p.ldr(X2, X24, LV_CUR_Y)
        p.ldrsw(X3, X25, SF_RIGHT_X); p.sub(X3, X3, X1)
        p.mov_imm(W4, 2); p.mov_imm(W5, 0x475569); p.mov_imm(W6, COLOR_NONE)
        p.bl("emit_draw_cmd"); p.mov_imm(X0, 12); p.bl("_lay_newline"); p.b(".done")

        # <img> (Unified CMD_IMAGE emit for both inline-flex & block!)
        p.label(".tag_img")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".done")
        if has_img:
            p.ldr(X0, X24, LV_SRC_PTR); p.ldr(X1, X24, LV_SRC_LEN); p.cbz(X1, ".img_alt_fb")
            p.bl("img_decode_src"); p.cbz(X0, ".img_alt_fb")
            p.mov(X25, X0); p.stp(X1, X2, SP, 0)
            p.add_imm(X26, X23, LAY_TEMP_PROPS); p.mov(X0, X19); p.mov(X1, X26); p.bl("_lay_match_css")

            p.mov_imm(X9, 0); p.mov_imm(X10, 0); p.ldr(W11, X26, RULE_OFF_MASK)
            p.tst_imm(W11, CSS_M_WIDTH); p.beq(".img_aw"); p.ldr(W9, X26, RULE_OFF_WIDTH); p.b(".img_ch")
            p.label(".img_aw")
            p.add_imm(X0, X23, LAY_WATTR_BUF); p.mov_imm(X1, 12); p.bl("atoi_u64")
            p.cbz(X1, ".img_ch"); p.mov(X9, X0)
            p.label(".img_ch")
            p.ldr(W11, X26, RULE_OFF_MASK)
            p.tst_imm(W11, CSS_M_HEIGHT); p.beq(".img_ah"); p.ldr(W10, X26, RULE_OFF_HEIGHT); p.b(".img_ar")
            p.label(".img_ah")
            p.str(X9, SP, 16); p.add_imm(X0, X23, LAY_HATTR_BUF); p.mov_imm(X1, 12); p.bl("atoi_u64")
            p.ldr(X9, SP, 16); p.cbz(X1, ".img_ar"); p.mov(X10, X0)

            p.label(".img_ar")
            p.ldp(X1, X2, SP, 0)
            p.cbnz(X9, ".img_hw"); p.cbnz(X10, ".img_wh"); p.mov(X9, X1); p.mov(X10, X2); p.b(".img_clamp")
            p.label(".img_hw")
            p.cbnz(X10, ".img_clamp"); p.mul(X10, X9, X2); p.udiv(X10, X10, X1); p.b(".img_clamp")
            p.label(".img_wh")
            p.mul(X9, X10, X1); p.udiv(X9, X9, X2)

            p.label(".img_clamp")
            p.bl("_lay_top_frame"); p.mov(X27, X0)
            p.ldrsw(X11, X27, SF_RIGHT_X); p.ldrsw(X12, X27, SF_LEFT_X); p.sub(X11, X11, X12)
            p.cmp(X9, X11); p.ble(".img_dok")
            p.mul(X10, X10, X11); p.udiv(X10, X10, X9); p.mov(X9, X11)
            p.label(".img_dok")
            p.mov_imm(X0, 4); p.cmp_imm(X9, 4); p.csel(X9, X0, X9, "lt")
            p.cmp_imm(X10, 4); p.csel(X10, X0, X10, "lt"); p.stp(X9, X10, SP, 16)

            p.mov_imm(X0, 0); p.ldr(W11, X26, RULE_OFF_MASK); p.tst_imm(W11, CSS_M_RADIUS); p.beq(".img_rs")
            p.ldr(W0, X26, RULE_OFF_RADIUS)
            p.label(".img_rs")
            p.str(X0, SP, 32)

            # Determine (x, y) & whether inline-flex child ([SP+72])!
            p.mov(X0, X27); p.bl("_lay_is_hflex"); p.str(X0, SP, 72); p.cbz(X0, ".img_blk_xy")
            p.ldr(X0, X24, LV_DEPTH); p.bl("_lay_fi_ptr"); p.mov(X26, X0)
            p.ldr(X0, STATE, ST_DRAW_CNT); p.ldr(X1, STATE, ST_LINK_CNT); p.stp(X0, X1, SP, 40)
            p.ldrsw(X1, X26, FI_CUR_X); p.ldrsw(X2, X26, FI_ROW_Y); p.b(".img_emit")
            p.label(".img_blk_xy")
            p.mov_imm(X0, 6); p.bl("_lay_newline"); p.ldrsw(X1, X27, SF_LEFT_X)
            p.ldrb(W9, X27, SF_ALIGN); p.cmp_imm(W9, 1); p.bne(".img_bx")
            p.ldrsw(X10, X27, SF_RIGHT_X); p.sub(X10, X10, X1); p.ldr(X11, SP, 16)
            p.subs(X10, X10, X11); p.ble(".img_bx"); p.add(X1, X1, X10, "lsr", 1)
            p.label(".img_bx")
            p.ldr(X2, X24, LV_CUR_Y)

            p.label(".img_emit")
            p.stp(X1, X2, SP, 56); p.mov_imm(W0, CMD_IMAGE)
            p.ldp(X3, X4, SP, 16); p.mov_imm(W5, 0); p.mov_imm(W6, COLOR_NONE)
            p.bl("emit_draw_cmd"); p.cmp_imm(X0, 0); p.blt(".done")
            p.str(X25, X1, CMD_OFF_PTR)
            p.ldp(X2, X3, SP, 0); p.str(W2, X1, CMD_OFF_LEN); p.str(W3, X1, CMD_OFF_EXTRA)
            p.ldr(X2, SP, 32); p.str(W2, X1, CMD_OFF_FLAGS)
            p.ldr(X0, SP, 72); p.cbz(X0, ".img_blk_adv")
            p.ldr(X0, X24, LV_DEPTH); p.ldp(X1, X2, SP, 40)
            p.ldp(X3, X5, SP, 56); p.ldp(X4, X6, SP, 16); p.bl("_lay_record_flex_child")
            p.ldp(X3, X5, SP, 56); p.ldp(X4, X6, SP, 16); p.ldrh(W7, X27, SF_GAP)
            p.add(X3, X3, X4); p.add(X3, X3, X7); p.str(W3, X26, FI_CUR_X); p.str(X3, X24, LV_CUR_X)
            p.add(X5, X5, X6); p.ldrsw(X8, X26, FI_MAX_Y); p.cmp(X5, X8); p.csel(X8, X5, X8, "gt")
            p.str(W8, X26, FI_MAX_Y); p.b(".done")
            p.label(".img_blk_adv")
            p.ldr(X2, X24, LV_CUR_Y); p.ldr(X3, SP, 24); p.add(X2, X2, X3); p.add_imm(X2, X2, 10)
            p.str(X2, X24, LV_CUR_Y); p.b(".done")

        p.label(".img_alt_fb")
        p.add_imm(X25, X23, LAY_ALT_BUF); p.ldrb(W0, X25, 0); p.cbz(W0, ".done")
        p.adr(X0, s_img_open); p.mov_imm(X1, 6); p.mov_imm(X2, 1); p.bl("_lay_emit_word")
        p.mov(X0, X25); p.bl("strlen"); p.add(X1, X25, X0); p.mov(X0, X25); p.bl("_lay_process_text")
        p.adr(X0, s_img_close); p.mov_imm(X1, 1); p.mov_imm(X2, 0); p.bl("_lay_emit_word"); p.b(".done")

        # <form>
        p.label(".tag_form")
        p.add_imm(X0, X23, LAY_FORM_ACTION); p.add_imm(X1, X23, LAY_ACT_ATTR); p.bl("strcpy_end")
        p.add_imm(X0, X23, LAY_METHOD_BUF); p.adr(X1, v_post); p.mov_imm(X2, 4); p.bl("strncasecmp")
        p.cmp_imm(X0, 0); p.cset(X0, "eq"); p.str(X0, X24, LV_FORM_POST); p.b(".push_element")

        # <input>
        p.label(".tag_input")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".done")
        p.add_imm(X25, X23, LAY_TYPE_BUF)
        p.mov(X0, X25); p.adr(X1, lbl_inp_skip); p.bl("_in_tag_list"); p.cbnz(X0, ".done")
        p.mov(X0, X25); p.adr(X1, lbl_inp_sub);  p.bl("_in_tag_list"); p.mov(X26, X0)
        p.mov_imm(X25, 280); p.mov_imm(X0, 92); p.cmp_imm(X26, 0); p.csel(X25, X0, X25, "ne")
        p.bl("_lay_top_frame"); p.mov(X27, X0)
        p.ldr(X9, X24, LV_CUR_X); p.add(X10, X9, X25); p.ldrsw(X11, X27, SF_RIGHT_X)
        p.cmp(X10, X11); p.ble(".inp_dr")
        p.ldr(X0, X24, LV_AT_LINE_START); p.cbnz(X0, ".inp_dr"); p.mov_imm(X0, 4); p.bl("_lay_newline")
        p.label(".inp_dr")
        p.ldr(X9, X24, LV_CUR_X); p.ldr(X10, X24, LV_CUR_Y); p.stp(X9, X10, SP, 0)
        p.mov_imm(W0, CMD_FILL_RECT); p.mov(W1, W9); p.mov(W2, W10); p.mov(W3, W25); p.mov_imm(W4, 30)
        p.mov_imm(W5, 0)
        p.mov_imm(W6, 0x000F172A); p.mov_imm(W7, 0x000284C7); p.cmp_imm(X26, 0); p.csel(W6, W7, W6, "ne")
        p.bl("emit_draw_cmd"); p.cmp_imm(X0, 0); p.blt(".inp_bd")
        p.mov_imm(W2, 6); p.str(W2, X1, CMD_OFF_FLAGS)
        p.label(".inp_bd")
        p.ldp(X9, X10, SP, 0)
        p.mov_imm(W0, CMD_BORDER_RECT); p.mov(W1, W9); p.mov(W2, W10); p.mov(W3, W25); p.mov_imm(W4, 30)
        p.mov_imm(W5, 0x00475569); p.mov_imm(W7, 0x0038BDF8); p.cmp_imm(X26, 0); p.csel(W5, W7, W5, "ne")
        p.mov_imm(W6, COLOR_NONE); p.bl("emit_draw_cmd"); p.cmp_imm(X0, 0); p.blt(".inp_abd")
        p.mov_imm(W2, 0xF01); p.str(W2, X1, CMD_OFF_EXTRA); p.mov_imm(W2, 6); p.str(W2, X1, CMD_OFF_FLAGS)
        p.label(".inp_abd")
        p.add_imm(X1, X23, LAY_VAL_BUF); p.ldrb(W0, X1, 0); p.cbnz(W0, ".inp_lbl")
        p.cbnz(X26, ".inp_ds")
        p.add_imm(X1, X23, LAY_PH_BUF); p.ldrb(W0, X1, 0); p.cbnz(W0, ".inp_lbl"); p.b(".inp_reg")
        p.label(".inp_ds")
        p.adr(X1, s_def_search)
        p.label(".inp_lbl")
        p.str(X1, SP, 16); p.mov(X0, X1); p.bl("strlen")
        p.cmp_imm(X0, 32); p.mov_imm(X2, 32); p.csel(X0, X2, X0, "hi"); p.str(X0, SP, 24)
        p.ldr(X9, STATE, ST_TEXT_POOL_POS); p.ldr(X10, STATE, ST_PTR_TEXT_POOL); p.add(X0, X10, X9)
        p.ldp(X1, X2, SP, 16); p.add(X9, X9, X2); p.str(X9, STATE, ST_TEXT_POOL_POS)
        p.str(X0, SP, 16); p.bl("memcpy")
        p.ldp(X9, X10, SP, 0)
        p.mov_imm(W0, CMD_TEXT); p.add_imm(W1, W9, 10); p.add_imm(W2, W10, 7)
        p.ldr(X3, SP, 24); p.lsl_imm(W3, W3, 3); p.mov_imm(W4, 16)
        p.mov_imm(W5, 0x0094A3B8); p.mov_imm(W7, 0x00FFFFFF); p.cmp_imm(X26, 0); p.csel(W5, W7, W5, "ne")
        p.mov_imm(W6, COLOR_NONE); p.bl("emit_draw_cmd"); p.cmp_imm(X0, 0); p.blt(".inp_reg")
        p.ldp(X2, X3, SP, 16); p.str(X2, X1, CMD_OFF_PTR); p.str(W3, X1, CMD_OFF_LEN)
        p.mov_imm(W2, FLG_CODE); p.mov_imm(W3, FLG_BOLD | FLG_CODE); p.cmp_imm(X26, 0); p.csel(W2, W3, W2, "ne")
        p.str(W2, X1, CMD_OFF_FLAGS)

        p.label(".inp_reg")
        p.ldr(X0, STATE, ST_INP_CNT); p.cmp_imm(X0, CAP_FORM_INP); p.bhs(".inp_adv")
        p.add_imm(X1, X0, 1); p.str(X1, STATE, ST_INP_CNT)
        p.ldr(X27, STATE, ST_PTR_URL_INPUT); p.add_imm(X27, X27, FORM_INP_OFF); p.add(X27, X27, X0, "lsl", 8)
        p.mov(X0, X27); p.mov_imm(X1, 0); p.mov_imm(X2, 256); p.bl("memset")
        p.ldp(X9, X10, SP, 0)
        p.str(W9, X27, INP_OFF_X); p.str(W10, X27, INP_OFF_Y); p.str(W25, X27, INP_OFF_W)
        p.mov_imm(W0, 30); p.str(W0, X27, INP_OFF_H)
        p.ldr(X0, X24, LV_FORM_POST); p.orr(W0, W26, W0, "lsl", 1); p.str(W0, X27, INP_OFF_SUBMIT)
        p.add_imm(X1, X23, LAY_NAME_BUF); p.ldrb(W0, X1, 0); p.cbnz(W0, ".inp_nm"); p.adr(X1, s_def_q)
        p.label(".inp_nm")
        p.add_imm(X0, X27, INP_OFF_NAME); p.bl("strcpy_end")
        p.add_imm(X0, X27, INP_OFF_ACTION); p.add_imm(X1, X23, LAY_FORM_ACTION); p.bl("strcpy_end")
        p.cbnz(X26, ".inp_adv")
        p.add_imm(X0, X27, INP_OFF_VAL); p.add_imm(X1, X23, LAY_VAL_BUF); p.bl("strcpy_end")
        p.add_imm(X1, X27, INP_OFF_VAL); p.sub(X0, X0, X1); p.str(W0, X27, INP_OFF_VLEN)
        p.label(".inp_adv")
        p.ldr(X9, SP, 0); p.add(X9, X9, X25); p.add_imm(X9, X9, 10); p.str(X9, X24, LV_CUR_X)
        p.ldr(X0, X24, LV_LINE_H); p.cmp_imm(X0, 34); p.mov_imm(X1, 34); p.csel(X0, X1, X0, "lo")
        p.str(X0, X24, LV_LINE_H); p.str(XZR, X24, LV_AT_LINE_START)
        p.mov_imm(X0, -1); p.str(X0, X24, LV_LINE_CMD_IDX); p.b(".done")

        # ---- Push new element StyleFrame ----
        p.label(".push_element")
        p.ldr(X25, X24, LV_DEPTH); p.cmp_imm(X25, 1); p.blt(".no_ac")
        p.bl("_lay_top_frame"); p.mov(X26, X0)
        p.mov(X0, X19); p.adr(X1, t_dt); p.bl("strcmp"); p.cbz(X0, ".ac_dt")
        p.mov(X0, X19); p.adr(X1, t_dd); p.bl("strcmp"); p.cbnz(X0, ".ac_sm")
        p.label(".ac_dt")
        p.mov(X0, X26); p.adr(X1, t_dt); p.bl("strcmp"); p.cbz(X0, ".do_ac")
        p.mov(X0, X26); p.adr(X1, t_dd); p.bl("strcmp"); p.cbz(X0, ".do_ac"); p.b(".no_ac")
        p.label(".ac_sm")
        p.mov(X0, X19); p.mov(X1, X26); p.bl("strcmp"); p.cbnz(X0, ".no_ac")
        p.mov(X0, X19); p.adr(X1, lbl_ac_same); p.bl("_in_tag_list"); p.cbz(X0, ".no_ac")
        p.label(".do_ac")
        p.mov(X0, X26); p.bl("_lay_handle_close_tag")
        p.label(".no_ac")

        p.ldr(X25, X24, LV_DEPTH); p.cmp_imm(X25, 62); p.bhs(".done")
        p.mov_imm(X9, SF_SIZE); p.mul(X9, X25, X9)
        p.add_imm(X26, X23, LAY_STACK_BASE); p.add(X26, X26, X9)
        p.add_imm(X27, X26, SF_SIZE)

        p.mov(X0, X27); p.mov(X1, X26); p.mov_imm(X2, SF_SIZE); p.bl("memcpy")
        p.mov(X0, X27); p.mov(X1, X19); p.mov_imm(X2, 15); p.bl("_copy_zstr")
        p.add_imm(X0, X27, SF_CLASS); p.add_imm(X1, X23, LAY_CLASS_BUF); p.mov_imm(X2, 47); p.bl("_copy_zstr")
        p.add_imm(X0, X27, SF_ID); p.add_imm(X1, X23, LAY_ID_BUF); p.mov_imm(X2, 19); p.bl("_copy_zstr")

        p.ldr(W0, X27, SF_COLOR); p.str(X0, SP, 64)

        # Reset non-inherited per-box fields (zero SF_PAD_Y..SF_START_CMD in one 32B block!)
        p.mov_imm(W0, COLOR_NONE); p.str(W0, X27, SF_BG); p.str(WZR, X27, SF_DISP)
        p.mov_imm(W0, -1); p.str(W0, X27, SF_BG_CMD); p.str(W0, X27, SF_BD_CMD)
        p.ldrb(W9, X27, SF_ALIGN); p.ldrb(W10, X27, SF_LINK_ACTIVE)
        p.stp(XZR, XZR, X27, SF_PAD_Y); p.stp(XZR, XZR, X27, SF_BD_W)
        p.strb(W9, X27, SF_ALIGN); p.strb(W10, X27, SF_LINK_ACTIVE)
        p.mov_imm(W0, 0x64748B); p.str(W0, X27, SF_BD_COL)
        p.ldr(W0, STATE, ST_DRAW_CNT); p.strh(W0, X27, SF_START_CMD)

        p.add_imm(X25, X25, 1); p.str(X25, X24, LV_DEPTH)
        p.mov(X0, X25); p.bl("_lay_fi_ptr")
        p.str(WZR, X0, FI_CNT); p.str(WZR, X0, FI_MAX_X)
        p.ldr(W1, STATE, ST_LINK_CNT); p.str(W1, X0, FI_START_LK)

        p.mov(X0, X19); p.adr(X1, lbl_hidden_tags); p.bl("_in_tag_list"); p.cbnz(X0, ".mark_hidden")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".done")

        # Record id="..." anchor
        p.add_imm(X0, X23, LAY_ID_BUF); p.ldrb(W1, X0, 0); p.cbz(W1, ".after_anc")
        p.ldr(X2, X24, LV_ANCHOR_CNT); p.cmp_imm(X2, CAP_ANCHORS); p.bhs(".after_anc")
        p.add_imm(X3, X2, 1); p.str(X3, X24, LV_ANCHOR_CNT)
        p.add_imm(X3, X23, LAY_ANCHORS); p.add(X3, X3, X2, "lsl", 5)
        p.ldr(X4, X24, LV_CUR_Y); p.str(X4, X3, ANC_OFF_Y)
        p.mov(X1, X0); p.mov(X0, X3); p.mov_imm(X2, 23); p.bl("_copy_zstr")
        p.label(".after_anc")

        # Match CSS3 rules + inline style="" + HTML bgcolor=""
        p.add_imm(X26, X23, LAY_TEMP_PROPS); p.mov(X0, X19); p.mov(X1, X26); p.bl("_lay_match_css")
        p.add_imm(X0, X23, LAY_BGATTR_BUF); p.ldrb(W1, X0, 0); p.cbz(W1, ".ua_defaults")
        p.bl("strlen"); p.mov(X1, X0); p.add_imm(X0, X23, LAY_BGATTR_BUF)
        p.bl("parse_css_color"); p.cbz(X1, ".ua_defaults")
        p.str(W0, X26, RULE_OFF_BG)
        p.ldr(W2, X26, RULE_OFF_MASK); p.orr_imm(W2, W2, CSS_M_BG); p.str(W2, X26, RULE_OFF_MASK)

        # ---- User-Agent defaults ----
        p.label(".ua_defaults")
        p.stp(XZR, XZR, SP, 24); p.stp(XZR, XZR, SP, 40); p.str(XZR, SP, 56)

        p.adr(X9, lbl_ua_tbl)
        p.label(".uat_lp")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".ua_custom")
        p.stp(X9, X10, SP, 0); p.mov(X0, X19); p.add_imm(X1, X9, 7); p.bl("strcmp")
        p.ldp(X9, X10, SP, 0); p.cbnz(X0, ".uat_nx")
        p.ldrb(W0, X9, 1); p.cbz(W0, ".uat_cw"); p.str(W0, X27, SF_DISP)
        p.label(".uat_cw")
        p.ldrb(W0, X9, 2); p.cbz(W0, ".uat_fl"); p.str(W0, X27, SF_CHARW)
        p.label(".uat_fl")
        p.ldrb(W0, X9, 3); p.cbz(W0, ".uat_mar")
        p.ldr(W1, X27, SF_FLAGS); p.orr(W1, W1, W0); p.str(W1, X27, SF_FLAGS)
        p.label(".uat_mar")
        p.ldrb(W0, X9, 4); p.cbz(W0, ".uat_ind"); p.str(X0, SP, 24)
        p.ldrb(W1, X9, 6); p.tbz(W1, 0, ".uat_ind"); p.strh(W0, X27, SF_MAR_BOT)
        p.label(".uat_ind")
        p.ldrb(W0, X9, 5); p.cbz(W0, ".uat_sp"); p.str(X0, SP, 48)
        p.label(".uat_sp")
        p.ldrb(W1, X9, 6); p.tbz(W1, 1, ".uat_sp2")
        p.ldr(W0, X27, SF_FLAGS); p.and_imm(W0, W0, ~FLG_LIST_OL & 0xFFFFFFFF); p.str(W0, X27, SF_FLAGS)
        p.label(".uat_sp2")
        p.tbz(W1, 2, ".apply_css")
        p.mov_imm(X0, 1); p.str(X0, X24, LV_NEED_SPACE); p.b(".apply_css")
        p.label(".uat_nx")
        p.add(X9, X9, X10); p.add_imm(X9, X9, 8); p.b(".uat_lp")

        p.label(".ua_custom")
        is_tag(t_html,       ".ua_page_root")
        is_tag(t_body,       ".ua_page_root")
        p.mov(X0, X19); p.adr(X1, lbl_block_divs); p.bl("_in_tag_list"); p.cbnz(X0, ".ua_div")
        is_tag(t_pre,        ".ua_pre")
        is_tag(t_code,       ".ua_code")
        is_tag(t_blockquote, ".ua_bq")
        is_tag(t_td,         ".ua_td")
        is_tag(t_a,          ".ua_a")
        is_tag(t_mark,       ".ua_mark")
        p.b(".apply_css")

        # <html> or <body>: update ST_PAGE_BG (inheriting <html> bg when <body> has none, per CSS spec!)
        p.label(".ua_page_root")
        p.mov_imm(W0, DISP_BLOCK); p.str(W0, X27, SF_DISP)
        p.ldr(W0, X26, RULE_OFF_MASK); p.tst_imm(W0, CSS_M_BG); p.beq(".pr_chk_html")
        p.ldr(W1, X26, RULE_OFF_BG); p.b(".pr_set_bg")
        p.label(".pr_chk_html")
        is_tag(t_body, ".pr_do_html"); p.b(".apply_css")
        p.label(".pr_do_html")
        p.adr(X0, t_html); p.adr(X1, s_empty); p.mov(X2, X1); p.mov_imm(X3, 0); p.mov_imm(X4, 0)
        p.add_imm(X5, X23, LAY_HTML_PROPS); p.bl("css_match_element")
        p.add_imm(X9, X23, LAY_HTML_PROPS); p.ldr(W0, X9, RULE_OFF_MASK)
        p.tst_imm(W0, CSS_M_BG); p.beq(".apply_css"); p.ldr(W1, X9, RULE_OFF_BG)
        p.label(".pr_set_bg")
        p.mov_imm(W2, COLOR_NONE); p.cmp(W1, W2); p.beq(".apply_css")
        p.str(X1, STATE, ST_PAGE_BG)
        p.mov(W0, W1); p.bl("_color_is_light"); p.str(X0, X24, LV_IS_LIGHT_PG)
        p.mov_imm(W1, DEFAULT_DARK_FG); p.mov_imm(W2, DEFAULT_LITE_FG)
        p.cmp_imm(W0, 0); p.csel(W1, W2, W1, "ne"); p.str(W1, X27, SF_COLOR); p.b(".apply_css")

        p.label(".ua_div")
        p.mov_imm(W0, DISP_BLOCK); p.str(W0, X27, SF_DISP); p.b(".apply_css")

        p.label(".ua_pre")
        p.mov_imm(W0, DISP_BLOCK); p.str(W0, X27, SF_DISP)
        p.mov_imm(W0, 8); p.str(W0, X27, SF_CHARW)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_PRE | FLG_CODE); p.str(W0, X27, SF_FLAGS)
        p.ldr(X0, X24, LV_IS_LIGHT_PG)
        p.mov_imm(W1, 0x1E293B); p.mov_imm(W2, 0xE2E8F0); p.cmp_imm(X0, 0); p.csel(W1, W2, W1, "ne")
        p.str(W1, X27, SF_BG)
        p.mov_imm(W1, 0xF01); p.str(W1, X27, SF_BD_W); p.mov_imm(W1, 0x475569); p.str(W1, X27, SF_BD_COL)
        p.mov_imm(X0, 10); p.str(X0, SP, 24); p.strh(W0, X27, SF_MAR_BOT); p.str(X0, SP, 40)
        p.mov_imm(X0, 12); p.str(X0, SP, 32); p.b(".apply_css")

        p.label(".ua_code")
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_CODE); p.str(W0, X27, SF_FLAGS)
        p.ldr(X0, X24, LV_IS_LIGHT_PG)
        p.mov_imm(W1, 0x7DD3FC); p.mov_imm(W2, 0x0F766E); p.cmp_imm(X0, 0); p.csel(W1, W2, W1, "ne")
        p.str(W1, X27, SF_COLOR); p.b(".apply_css")

        p.label(".ua_bq")
        p.mov_imm(W0, DISP_BLOCK); p.str(W0, X27, SF_DISP)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_ITALIC); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 10); p.str(X0, SP, 24); p.strh(W0, X27, SF_MAR_BOT)
        p.mov_imm(X0, 20); p.str(X0, SP, 48); p.mov_imm(X0, 12); p.str(X0, SP, 32)
        p.mov_imm(X0, 8);  p.str(X0, SP, 40); p.mov_imm(X0, 1);  p.str(X0, SP, 56); p.b(".apply_css")

        p.label(".ua_td")
        p.ldr(W0, X26, RULE_OFF_MASK); p.tst_imm(W0, CSS_M_BG); p.beq(".td_inl")
        p.mov_imm(W0, DISP_BLOCK); p.str(W0, X27, SF_DISP)
        p.mov_imm(X0, 4); p.str(X0, SP, 24); p.strh(W0, X27, SF_MAR_BOT)
        p.mov_imm(X0, 10); p.str(X0, SP, 32); p.mov_imm(X0, 6); p.str(X0, SP, 40); p.b(".apply_css")
        p.label(".td_inl")
        p.mov_imm(X0, 1); p.str(X0, X24, LV_NEED_SPACE); p.b(".apply_css")

        p.label(".ua_a")
        p.add_imm(X1, X23, LAY_HREF_BUF); p.ldrb(W0, X1, 0); p.cbz(W0, ".apply_css")
        p.add_imm(X0, X23, LAY_ACTIVE_HREF); p.bl("strcpy_end")
        p.mov_imm(W0, 1); p.strb(W0, X27, SF_LINK_ACTIVE)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_LINK | FLG_UNDERLINE); p.str(W0, X27, SF_FLAGS)
        p.ldr(W0, X27, SF_COLOR); p.bl("_color_is_light")
        p.mov_imm(W1, DEFAULT_LITE_LK); p.mov_imm(W2, DEFAULT_DARK_LK)
        p.cmp_imm(W0, 0); p.csel(W1, W2, W1, "ne"); p.str(W1, X27, SF_COLOR); p.b(".apply_css")

        p.label(".ua_mark")
        p.mov_imm(W0, 0x0F172A); p.str(W0, X27, SF_COLOR)

        # ---- Apply matched CSS3 properties ----
        p.label(".apply_css")
        p.ldr(W25, X26, RULE_OFF_MASK)

        # 1. display:none & WCAG .sr-only clipping
        p.tst_imm(W25, CSS_M_DISP); p.beq(".chk_sr_clip")
        p.ldr(W0, X26, RULE_OFF_DISP); p.cmp_imm(W0, DISP_NONE); p.beq(".mark_hidden")
        p.str(W0, X27, SF_DISP)
        p.label(".chk_sr_clip")
        p.tst_imm(W25, CSS_M_OVERFLOW); p.beq(".c_col")
        p.ldr(W0, X26, RULE_OFF_OVERFLOW); p.cbz(W0, ".c_col")
        p.tst_imm(W25, CSS_M_WIDTH);  p.beq(".c_col")
        p.tst_imm(W25, CSS_M_HEIGHT); p.beq(".c_col")
        p.ldr(W0, X26, RULE_OFF_WIDTH);  p.cmp_imm(W0, 2); p.bhi(".c_col")
        p.ldr(W0, X26, RULE_OFF_HEIGHT); p.cmp_imm(W0, 2); p.bls(".mark_hidden")

        # 2. color (honors COLOR_INHERIT!)
        p.label(".c_col")
        p.tst_imm(W25, CSS_M_COLOR); p.beq(".c_bg")
        p.ldr(W0, X26, RULE_OFF_COLOR)
        p.mov_imm(W1, COLOR_NONE); p.cmp(W0, W1); p.beq(".c_bg")
        p.mov_imm(W1, COLOR_INHERIT); p.cmp(W0, W1); p.bne(".c_cst")
        p.ldr(X0, SP, 64)
        p.label(".c_cst")
        p.str(W0, X27, SF_COLOR)

        # 3. background (+ auto contrast if color unset)
        p.label(".c_bg")
        p.tst_imm(W25, CSS_M_BG); p.beq(".c_fs")
        p.ldr(W0, X26, RULE_OFF_BG); p.str(W0, X27, SF_BG)
        p.mov_imm(W1, COLOR_NONE); p.cmp(W0, W1); p.beq(".c_fs")
        p.tst_imm(W25, CSS_M_COLOR); p.bne(".c_fs")
        p.bl("_color_is_light")
        p.mov_imm(W1, DEFAULT_DARK_FG); p.mov_imm(W2, DEFAULT_LITE_FG)
        p.cmp_imm(W0, 0); p.csel(W1, W2, W1, "ne"); p.str(W1, X27, SF_COLOR)

        # 4. Continuous CSS font-size -> char_w (6..40 -> true 12px..80px vector typography!)
        p.label(".c_fs")
        p.tst_imm(W25, CSS_M_FSIZE); p.beq(".c_flgs")
        p.ldr(W0, X26, RULE_OFF_FSIZE)
        p.add_imm(W1, W0, 1); p.lsr_imm(W1, W1, 1)
        p.cmp_imm(W1, 6);  p.mov_imm(W2, 6);  p.csel(W1, W2, W1, "lo")
        p.cmp_imm(W1, 40); p.mov_imm(W2, 40); p.csel(W1, W2, W1, "hi")
        p.str(W1, X27, SF_CHARW)

        # 5. Flag-based CSS properties (font-weight, text-transform, text-decoration, list-style)
        p.label(".c_flgs")
        p.ldr(W1, X27, SF_FLAGS)
        p.tst_imm(W25, CSS_M_BOLD); p.beq(".c_txf")
        p.and_imm(W1, W1, ~FLG_BOLD & 0xFFFFFFFF)
        p.ldr(W0, X26, RULE_OFF_BOLD); p.cbz(W0, ".c_txf"); p.orr_imm(W1, W1, FLG_BOLD)
        p.label(".c_txf")
        p.tst_imm(W25, CSS_M_TEXT_XF); p.beq(".c_tdec")
        p.and_imm(W1, W1, ~(FLG_UPPER | FLG_LOWER) & 0xFFFFFFFF)
        p.ldr(W0, X26, RULE_OFF_TEXT_XF)
        p.cmp_imm(W0, 1); p.bne(".c_txlo"); p.orr_imm(W1, W1, FLG_UPPER); p.b(".c_tdec")
        p.label(".c_txlo")
        p.cmp_imm(W0, 2); p.bne(".c_tdec"); p.orr_imm(W1, W1, FLG_LOWER)
        p.label(".c_tdec")
        p.tst_imm(W25, CSS_M_TEXT_DEC); p.beq(".c_list")
        p.and_imm(W1, W1, ~FLG_UNDERLINE & 0xFFFFFFFF)
        p.ldr(W0, X26, RULE_OFF_TEXT_DEC); p.cmp_imm(W0, 2); p.bne(".c_list")
        p.orr_imm(W1, W1, FLG_UNDERLINE)
        p.label(".c_list")
        p.tst_imm(W25, CSS_M_LIST_ST); p.beq(".c_fst")
        p.ldr(W0, X26, RULE_OFF_LIST_ST); p.cbz(W0, ".c_fst")
        p.orr_imm(W1, W1, FLG_NOLIST); p.str(XZR, SP, 48)
        p.label(".c_fst")
        p.str(W1, X27, SF_FLAGS)

        # 6. Table-driven scalar copy for ALL 15 remaining CSS properties (align..pad_x)!
        p.adr(X9, lbl_sf_copy)
        p.label(".sfc_lp")
        p.ldrb(W10, X9, 0); p.cmp_imm(W10, 0xFF); p.beq(".c_layout")
        p.ldrb(W11, X9, 1); p.ldrb(W12, X9, 2); p.add_imm(X9, X9, 3)
        p.lsr(W0, W25, W10); p.tbz(W0, 0, ".sfc_lp")
        p.add_imm(X13, X10, RULE_OFF_COLOR >> 2); p.ldr_reg(W0, X26, X13, scaled=True)
        p.cbnz(W12, ".sfc_k1"); p.strb_reg(W0, X27, X11); p.b(".sfc_lp")
        p.label(".sfc_k1")
        p.cmp_imm(W12, 1); p.bne(".sfc_k2"); p.strh_reg(W0, X27, X11); p.b(".sfc_lp")
        p.label(".sfc_k2")
        p.cmp_imm(W12, 2); p.bne(".sfc_cl"); p.str_reg(W0, X27, X11); p.b(".sfc_lp")
        p.label(".sfc_cl")
        p.mov_imm(W1, 80)
        p.cmp_imm(W12, 3); p.bne(".sfc_c4"); p.mov_imm(W1, 64)
        p.label(".sfc_c4")
        p.cmp_imm(W12, 4); p.bne(".sfc_cm"); p.mov_imm(W1, 900)
        p.label(".sfc_cm")
        p.cmp(W0, W1); p.csel(W0, W1, W0, "hi")
        p.cmp_imm(W12, 6); p.beq(".sfc_sp")
        p.strh_reg(W0, X27, X11); p.b(".sfc_lp")
        p.label(".sfc_sp")
        p.str_reg(X0, SP, X11); p.b(".sfc_lp")

        # ---- Layout Positioning ----
        p.label(".c_layout")
        p.ldrb(W0, X27, SF_POS); p.cbz(W0, ".chk_hflex_p")
        p.ldr(X0, X24, LV_DEPTH); p.bl("_lay_fi_ptr")
        p.ldr(X1, X24, LV_CUR_X); p.str(W1, X0, FI_SAVE_X)
        p.ldr(X1, X24, LV_CUR_Y); p.str(W1, X0, FI_SAVE_Y)
        p.ldrb(W1, X27, SF_POS); p.cmp_imm(W1, 2); p.bne(".chk_hflex_p")
        p.str(XZR, X24, LV_CUR_Y)

        p.label(".chk_hflex_p")
        p.sub_imm(X15, X27, SF_SIZE); p.mov(X0, X15); p.bl("_lay_is_hflex")
        p.cbnz(X0, ".as_hflex_child")

        p.ldr(W0, X27, SF_DISP)
        p.cmp_imm(W0, DISP_INLINE_FLEX);  p.beq(".as_inl_pill")
        p.cmp_imm(W0, DISP_INLINE_BLOCK); p.beq(".as_inl_pill")
        p.cbnz(W0, ".normal_block_pos")
        p.ldr(W1, X27, SF_BG); p.mov_imm(W2, COLOR_NONE); p.cmp(W1, W2); p.bne(".as_inl_pill")
        p.ldr(W1, X27, SF_BD_W); p.and_imm(W1, W1, 0xFF); p.cbnz(W1, ".as_inl_pill")
        p.ldr(X1, SP, 32); p.cbnz(X1, ".as_inl_pill")
        p.b(".chk_self_close")

        # Case 1: Inline pill / inline-flex / inline-block
        p.label(".as_inl_pill")
        p.mov_imm(W0, 1); p.strb(W0, X27, SF_IS_INL_BOX)
        p.ldr(X9, X24, LV_CUR_X)
        p.ldr(X0, X24, LV_AT_LINE_START); p.cbnz(X0, ".aip_nosp")
        p.ldr(X0, X24, LV_NEED_SPACE);    p.cbz(X0, ".aip_nosp")
        p.mov_imm(W0, ord(" ")); p.ldr(W1, X27, SF_CHARW); p.ldr(W2, X27, SF_FLAGS); p.bl("font_char_adv")
        p.add(X9, X9, X0); p.str(X9, X24, LV_CUR_X); p.str(XZR, X24, LV_NEED_SPACE)
        p.label(".aip_nosp")
        p.ldr(X11, X24, LV_CUR_Y); p.ldrsw(X10, X27, SF_RIGHT_X); p.b(".emit_box_visuals")

        # Case 2: Direct child of horizontal flex / grid container
        p.label(".as_hflex_child")
        p.sub_imm(X15, X27, SF_SIZE)
        p.ldr(X0, X24, LV_DEPTH); p.sub_imm(X0, X0, 1); p.bl("_lay_fi_ptr"); p.mov(X14, X0)
        p.ldrsw(X9, X14, FI_CUR_X); p.ldrsw(X11, X14, FI_ROW_Y); p.ldrsw(X10, X15, SF_RIGHT_X)

        p.mov_imm(X12, 0)
        p.tst_imm(W25, CSS_M_WIDTH); p.beq(".hf_cg")
        p.ldr(W12, X26, RULE_OFF_WIDTH); p.cmp_imm(X12, 40); p.bhs(".hf_fw")
        p.label(".hf_cg")
        p.ldr(W0, X15, SF_DISP); p.cmp_imm(W0, DISP_GRID); p.bne(".hf_sh")
        p.ldrb(W1, X15, SF_GRID_COLS); p.cmp_imm(W1, 2); p.blo(".hf_sh")
        p.ldrsw(X2, X15, SF_LEFT_X); p.sub(X12, X10, X2)
        p.ldrh(W3, X15, SF_GAP); p.sub_imm(X4, X1, 1); p.mul(X4, X4, X3)
        p.subs(X12, X12, X4); p.csel(X12, XZR, X12, "lt"); p.udiv(X12, X12, X1)

        p.label(".hf_fw")
        p.mov_imm(W0, 2); p.strb(W0, X27, SF_IS_INL_BOX)
        p.add(X13, X9, X12); p.cmp(X13, X10); p.ble(".hf_fok")
        p.ldrsw(X2, X15, SF_LEFT_X); p.cmp(X9, X2); p.ble(".hf_fok")
        p.mov(X9, X2); p.ldrsw(X11, X14, FI_MAX_Y); p.ldrh(W3, X15, SF_GAP)
        p.cmp_imm(X3, 12); p.mov_imm(X4, 12); p.csel(X3, X4, X3, "lo"); p.add(X11, X11, X3)
        p.str(W9, X14, FI_CUR_X); p.str(W11, X14, FI_ROW_Y)
        p.label(".hf_fok")
        p.add(X10, X9, X12); p.b(".hf_rc")

        p.label(".hf_sh")
        p.mov_imm(W0, 1); p.strb(W0, X27, SF_IS_INL_BOX)
        p.label(".hf_rc")
        p.stp(X9, X10, SP, 0); p.str(X11, SP, 16)
        p.mov(X0, X9); p.mov(X1, X11); p.mov_imm(X2, 0); p.bl("_lay_reset_cur")
        p.ldp(X9, X10, SP, 0); p.ldr(X11, SP, 16); p.b(".emit_box_visuals")

        # Case 3: Normal block / flex-column container
        p.label(".normal_block_pos")
        p.ldr(X0, SP, 24); p.bl("_lay_newline")
        p.ldrsw(X9, X27, SF_LEFT_X); p.ldrsw(X10, X27, SF_RIGHT_X)
        p.ldr(X11, SP, 48); p.add(X9, X9, X11)

        p.mov_imm(X12, 0)
        p.tst_imm(W25, CSS_M_WIDTH); p.beq(".chk_mw"); p.ldr(W12, X26, RULE_OFF_WIDTH)
        p.label(".chk_mw")
        p.tst_imm(W25, CSS_M_MAX_W); p.beq(".res_w")
        p.ldr(W13, X26, RULE_OFF_MAX_W)
        p.tst_imm(W13, LEN_CH_TAG); p.beq(".mw_px")
        p.and_imm(W13, W13, 0xFFF); p.ldr(W14, X27, SF_CHARW); p.mul(X13, X13, X14)
        p.ldr(W14, X27, SF_FLAGS); p.tst_imm(W14, FLG_BOLD); p.beq(".mw_px")
        p.add(X13, X13, X13, "lsr", 3)
        p.label(".mw_px")
        p.cbz(X12, ".use_mw"); p.cmp(X13, X12); p.csel(X12, X13, X12, "lo"); p.b(".res_w")
        p.label(".use_mw")
        p.mov(X12, X13)

        p.label(".res_w")
        p.cmp_imm(X12, 40); p.blo(".chk_mx")
        p.sub(X13, X10, X9); p.cmp(X12, X13); p.bhs(".chk_mx")
        p.tst_imm(W25, CSS_M_MAR_X); p.beq(".chk_pc")
        p.ldr(W14, X26, RULE_OFF_MAR_X); p.mov_imm(W15, 0xFFFF); p.cmp(W14, W15); p.beq(".do_cb")
        p.label(".chk_pc")
        p.sub_imm(X15, X27, SF_SIZE); p.ldrb(W14, X15, SF_ALIGN_IT); p.cmp_imm(W14, 1); p.bne(".sw_l")
        p.label(".do_cb")
        p.sub(X14, X13, X12); p.add(X9, X9, X14, "lsr", 1)
        p.label(".sw_l")
        p.add(X10, X9, X12); p.b(".box_ok")

        p.label(".chk_mx")
        p.tst_imm(W25, CSS_M_MAR_X); p.beq(".box_ok")
        p.ldr(W14, X26, RULE_OFF_MAR_X); p.mov_imm(W15, 0xFFFF); p.cmp(W14, W15); p.beq(".box_ok")
        p.cmp_imm(W14, 80); p.mov_imm(W15, 80); p.csel(W14, W15, W14, "hi")
        p.add(X9, X9, X14); p.sub(X10, X10, X14)

        p.label(".box_ok")
        p.add_imm(X11, X9, 120); p.cmp(X10, X11); p.csel(X10, X11, X10, "lt")
        p.ldr(X11, X24, LV_CUR_Y)

        # ---- Emit Box FILL_RECT & BORDER_RECT ----
        p.label(".emit_box_visuals")
        p.str(W9, X27, SF_BOX_LEFT_X); p.str(W11, X27, SF_BOX_TOP_Y)
        p.stp(X9, X10, SP, 0); p.str(X11, SP, 16)
        is_tag(t_body, ".set_inner"); is_tag(t_html, ".set_inner")
        p.ldrb(W0, X27, SF_POS); p.cmp_imm(W0, 1); p.beq(".set_inner")

        p.ldr(W6, X27, SF_BG); p.mov_imm(W1, COLOR_NONE); p.cmp(W6, W1); p.beq(".try_bd")
        p.ldp(X9, X10, SP, 0); p.ldr(X11, SP, 16)
        p.mov_imm(W0, CMD_FILL_RECT); p.mov(W1, W9); p.mov(W2, W11)
        p.sub(W3, W10, W9); p.mov_imm(W4, 0); p.mov_imm(W5, 0); p.bl("emit_draw_cmd")
        p.str(W0, X27, SF_BG_CMD); p.cmp_imm(X0, 0); p.blt(".try_bd")
        p.ldrh(W2, X27, SF_RADIUS); p.str(W2, X1, CMD_OFF_FLAGS)

        p.label(".try_bd")
        p.ldr(W12, X27, SF_BD_W); p.and_imm(W0, W12, 0xFF); p.cbz(W0, ".try_bq")
        p.ldr(W5, X27, SF_BD_COL); p.mov_imm(W1, COLOR_NONE); p.cmp(W5, W1); p.beq(".try_bq")
        p.ldp(X9, X10, SP, 0); p.ldr(X11, SP, 16)
        p.mov_imm(W0, CMD_BORDER_RECT); p.mov(W1, W9); p.mov(W2, W11)
        p.sub(W3, W10, W9); p.mov_imm(W4, 0); p.mov_imm(W6, COLOR_NONE); p.bl("emit_draw_cmd")
        p.str(W0, X27, SF_BD_CMD); p.cmp_imm(X0, 0); p.blt(".set_inner")
        p.ldr(W2, X27, SF_BD_W); p.str(W2, X1, CMD_OFF_EXTRA)
        p.ldrh(W2, X27, SF_RADIUS); p.str(W2, X1, CMD_OFF_FLAGS); p.b(".set_inner")

        p.label(".try_bq")
        p.ldr(X13, SP, 56); p.cbz(X13, ".set_inner")
        p.ldp(X9, X10, SP, 0); p.ldr(X11, SP, 16)
        p.mov_imm(W0, CMD_FILL_RECT); p.mov(W1, W9); p.mov(W2, W11)
        p.mov_imm(W3, 4); p.mov_imm(W4, 0); p.mov_imm(W5, 0); p.mov_imm(W6, 0x38BDF8)
        p.bl("emit_draw_cmd"); p.str(W0, X27, SF_BD_CMD)

        # ---- Set Inner Padding Bounds & Init Horizontal Flex Container ----
        p.label(".set_inner")
        p.ldp(X9, X10, SP, 0); p.ldr(X11, SP, 16); p.ldp(X12, X13, SP, 32)
        p.strh(W12, X27, SF_PAD_X); p.strh(W13, X27, SF_PAD_Y)
        p.add(X9, X9, X12); p.sub(X10, X10, X12)
        p.ldrb(W0, X27, SF_IS_INL_BOX); p.cbnz(W0, ".si_ok")
        p.add_imm(X14, X9, 80); p.cmp(X10, X14); p.csel(X10, X14, X10, "lt")
        p.label(".si_ok")
        p.str(W9, X27, SF_LEFT_X); p.str(W10, X27, SF_RIGHT_X); p.add(X11, X11, X13)
        p.ldrb(W0, X27, SF_IS_INL_BOX); p.cmp_imm(W0, 1); p.cset(X2, "eq")
        p.mov(X0, X9); p.mov(X1, X11); p.bl("_lay_reset_cur")

        p.mov(X0, X27); p.bl("_lay_is_hflex"); p.cbz(X0, ".after_hf_init")
        p.ldr(X0, X24, LV_DEPTH); p.bl("_lay_fi_ptr")
        p.ldrsw(X9, X27, SF_LEFT_X); p.ldr(X11, X24, LV_CUR_Y)
        p.str(WZR, X0, FI_CNT); p.str(W9, X0, FI_CUR_X); p.str(W11, X0, FI_ROW_Y); p.str(W11, X0, FI_MAX_Y)
        p.label(".after_hf_init")

        is_tag(t_li, ".do_li"); p.b(".chk_self_close")
        p.label(".do_li")
        p.ldr(W0, X27, SF_FLAGS); p.tst_imm(W0, FLG_NOLIST); p.bne(".chk_self_close")
        p.tst_imm(W0, FLG_LIST_OL); p.bne(".li_ol")
        p.adr(X0, s_bullet); p.mov_imm(X1, 2); p.mov_imm(X2, 0); p.bl("_lay_emit_word"); p.b(".chk_self_close")
        p.label(".li_ol")
        p.sub_imm(X1, X27, SF_SIZE); p.ldrh(W2, X1, SF_LIST_CNT); p.add_imm(W2, W2, 1); p.strh(W2, X1, SF_LIST_CNT)
        p.mov(X0, SP); p.mov(X1, X2); p.bl("itoa_u64")
        p.mov(X1, X0); p.mov(X0, SP); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.adr(X0, s_dotsp); p.mov_imm(X1, 2); p.mov_imm(X2, 0); p.bl("_lay_emit_word"); p.b(".chk_self_close")

        p.label(".mark_hidden")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".chk_self_close")
        p.ldr(X0, X24, LV_DEPTH); p.str(X0, X24, LV_HIDDEN_DEPTH)

        p.label(".chk_self_close")
        p.cbz(X22, ".done"); p.mov(X0, X19); p.bl("_lay_handle_close_tag")
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=80)

    # ==================================================================
    # _lay_handle_close_tag(tag_ptr=X0)
    # ==================================================================
    with p.func("_lay_handle_close_tag"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26], stack_bytes=32)
        p.mov(X19, X0); p.ldr(X20, STATE, ST_PTR_SCRATCH); p.add_imm(X21, X20, LAY_VARS)

        p.mov(X0, X19); p.adr(X1, t_title); p.bl("strcmp"); p.cbnz(X0, ".chk_cs")
        p.str(XZR, X21, LV_IN_TITLE); p.b(".done")
        p.label(".chk_cs")
        p.mov(X0, X19); p.adr(X1, t_style); p.bl("strcmp"); p.cbnz(X0, ".search")
        p.str(XZR, X21, LV_IN_STYLE); p.b(".done")

        p.label(".search")
        p.ldr(X22, X21, LV_DEPTH); p.mov(X23, X22); p.mov_imm(X24, 0)
        p.label(".flp")
        p.cmp_imm(X23, 1); p.blt(".done"); p.cmp_imm(X24, 8); p.bhs(".done")
        p.mov_imm(X9, SF_SIZE); p.mul(X9, X23, X9)
        p.add_imm(X0, X20, LAY_STACK_BASE); p.add(X0, X0, X9)
        p.mov(X1, X19); p.bl("strcmp"); p.cbz(X0, ".pop_loop")
        p.sub_imm(X23, X23, 1); p.add_imm(X24, X24, 1); p.b(".flp")

        p.label(".pop_loop")
        p.cmp(X22, X23); p.blt(".done")
        p.mov_imm(X9, SF_SIZE); p.mul(X9, X22, X9)
        p.add_imm(X24, X20, LAY_STACK_BASE); p.add(X24, X24, X9)
        p.mov(X0, X22); p.bl("_lay_fi_ptr"); p.mov(X25, X0)

        p.ldr(X0, X21, LV_HIDDEN_DEPTH); p.cmp(X0, X22); p.bne(".pop_vis")
        p.mov_imm(X0, -1); p.str(X0, X21, LV_HIDDEN_DEPTH); p.b(".pop_dec")

        p.label(".pop_vis")
        p.ldr(X0, X21, LV_HIDDEN_DEPTH); p.cmp_imm(X0, 0); p.bge(".pop_dec")

        # 1. Finalize horizontal flex / grid container
        p.mov(X0, X24); p.bl("_lay_is_hflex"); p.cbz(X0, ".chk_inl_box")
        p.ldr(W0, X25, FI_CNT); p.cbz(W0, ".chk_inl_box")
        p.mov(X0, X24); p.mov(X1, X22); p.bl("_lay_finalize_hflex")
        p.ldrsw(X1, X25, FI_ROW_Y); p.add(X1, X1, X0)
        p.ldr(X2, X21, LV_CUR_Y); p.cmp(X1, X2); p.csel(X2, X1, X2, "gt"); p.str(X2, X21, LV_CUR_Y)
        p.mov_imm(X0, 1); p.str(X0, X21, LV_AT_LINE_START)

        # 2. Inline pill / shrink-to-fit / flex-row child
        p.label(".chk_inl_box")
        p.ldrb(W26, X24, SF_IS_INL_BOX); p.cbz(W26, ".not_inl_box")
        p.cmp_imm(W26, 2); p.beq(".ib_fixed")
        p.ldr(W0, X25, FI_CNT); p.cbz(W0, ".ib_umx")
        p.ldrsw(X9, X25, FI_CUR_X); p.ldrh(W1, X24, SF_GAP); p.sub(X9, X9, X1); p.b(".ib_w")
        p.label(".ib_umx")
        p.ldr(X9, X21, LV_CUR_X); p.ldrsw(X1, X25, FI_MAX_X); p.cmp(X1, X9); p.csel(X9, X1, X9, "gt")
        p.label(".ib_w")
        p.ldrsw(X10, X24, SF_LEFT_X); p.subs(X11, X9, X10); p.csel(X11, XZR, X11, "lt")
        p.ldrh(W1, X24, SF_PAD_X); p.add(X11, X11, X1, "lsl", 1)
        p.ldr(X12, X21, LV_CUR_Y); p.ldr(X1, X21, LV_AT_LINE_START); p.cbnz(X1, ".ib_h1")
        p.ldr(X2, X21, LV_LINE_H); p.add(X12, X12, X2)
        p.label(".ib_h1")
        p.ldrsw(X13, X24, SF_BOX_TOP_Y); p.ldrh(W14, X24, SF_PAD_Y); p.add(X13, X13, X14)
        p.subs(X12, X12, X13); p.csel(X12, XZR, X12, "lt"); p.add(X13, X12, X14, "lsl", 1)
        p.ldrh(W15, X24, SF_MIN_H); p.cmp(X15, X13); p.csel(X15, X15, X13, "gt")
        p.subs(X2, X15, X13); p.ble(".ib_hok")
        p.stp(X11, X15, SP, 0)
        p.mov(X0, X24); p.mov(X1, X25); p.lsr_imm(X2, X2, 1); p.bl("_lay_shift_inner")
        p.ldp(X11, X15, SP, 0)
        p.label(".ib_hok")
        p.mov(X12, X15); p.b(".ib_bp")

        p.label(".ib_fixed")
        p.ldrh(W0, X24, SF_PAD_Y); p.bl("_lay_newline")
        p.ldrsw(X9, X24, SF_RIGHT_X); p.ldrh(W1, X24, SF_PAD_X); p.add(X9, X9, X1)
        p.ldrsw(X10, X24, SF_BOX_LEFT_X); p.sub(X11, X9, X10)
        p.ldr(X12, X21, LV_CUR_Y); p.ldrsw(X13, X24, SF_BOX_TOP_Y); p.sub(X12, X12, X13)
        p.ldrh(W15, X24, SF_MIN_H); p.cmp(X15, X12); p.csel(X12, X15, X12, "gt")

        p.label(".ib_bp")
        p.cmp_imm(X12, 16); p.mov_imm(X0, 16); p.csel(X12, X0, X12, "lt")
        p.stp(X11, X12, SP, 0)
        p.mov(X0, X24); p.mov(X1, X11); p.mov(X2, X12); p.bl("_lay_backpatch_wh")
        p.ldrb(W0, X24, SF_LINK_ACTIVE); p.cbz(W0, ".ib_parent")
        p.ldrsw(X13, X25, FI_START_LK); p.ldr(X14, STATE, ST_LINK_CNT); p.cmp(X13, X14); p.bhs(".ib_parent")
        p.ldr(X14, STATE, ST_PTR_LINKS); p.add(X14, X14, X13, "lsl", 8)
        p.ldrsw(X0, X24, SF_BOX_LEFT_X); p.str(W0, X14, LINK_OFF_X)
        p.ldrsw(X0, X24, SF_BOX_TOP_Y);  p.str(W0, X14, LINK_OFF_Y)
        p.ldp(X11, X12, SP, 0); p.str(W11, X14, LINK_OFF_W); p.str(W12, X14, LINK_OFF_H)

        p.label(".ib_parent")
        p.sub_imm(X13, X24, SF_SIZE); p.mov(X0, X13); p.bl("_lay_is_hflex"); p.cbz(X0, ".ib_norm_p")
        p.sub_imm(X0, X22, 1); p.ldrh(W1, X24, SF_START_CMD); p.ldrsw(X2, X25, FI_START_LK)
        p.ldrsw(X3, X24, SF_BOX_LEFT_X); p.ldr(X4, SP, 0)
        p.ldrsw(X5, X24, SF_BOX_TOP_Y);  p.ldr(X6, SP, 8); p.bl("_lay_record_flex_child")
        p.sub_imm(X0, X22, 1); p.bl("_lay_fi_ptr"); p.mov(X14, X0)
        p.sub_imm(X13, X24, SF_SIZE); p.ldrh(W7, X13, SF_GAP)
        p.cbnz(W7, ".ib_gok"); p.cmp_imm(W26, 2); p.bne(".ib_gok"); p.mov_imm(W7, 16)
        p.label(".ib_gok")
        p.ldrsw(X3, X24, SF_BOX_LEFT_X); p.ldp(X4, X6, SP, 0)
        p.add(X3, X3, X4); p.add(X3, X3, X7); p.str(W3, X14, FI_CUR_X); p.str(X3, X21, LV_CUR_X)
        p.ldrsw(X5, X24, SF_BOX_TOP_Y); p.add(X5, X5, X6)
        p.ldrsw(X8, X14, FI_MAX_Y); p.cmp(X5, X8); p.csel(X8, X5, X8, "gt"); p.str(W8, X14, FI_MAX_Y)
        p.ldrsw(X5, X14, FI_ROW_Y); p.str(X5, X21, LV_CUR_Y)
        p.mov_imm(X0, 1); p.str(X0, X21, LV_AT_LINE_START); p.mov_imm(X0, -1); p.str(X0, X21, LV_LINE_CMD_IDX)
        p.b(".chk_pos_restore")

        p.label(".ib_norm_p")
        p.sub_imm(X13, X24, SF_SIZE)
        p.ldrsw(X3, X24, SF_BOX_LEFT_X); p.ldp(X4, X6, SP, 0)
        p.ldrsw(X5, X24, SF_BOX_TOP_Y);  p.add(X7, X3, X4)
        p.ldrsw(X8, X13, SF_RIGHT_X);    p.ldrsw(X9, X13, SF_LEFT_X)
        p.cmp(X7, X8); p.ble(".ib_np_fit"); p.cmp(X3, X9); p.ble(".ib_np_fit")
        p.ldrb(W10, X13, SF_ALIGN); p.cbz(W10, ".ib_np_mv")
        p.mov_imm(W0, ord(" ")); p.ldr(W1, X13, SF_CHARW); p.ldr(W2, X13, SF_FLAGS); p.bl("font_char_adv")
        p.sub_imm(X13, X24, SF_SIZE); p.ldrsw(X3, X24, SF_BOX_LEFT_X); p.sub(X3, X3, X0)
        p.ldrsw(X8, X13, SF_RIGHT_X); p.subs(X4, X8, X3); p.ble(".ib_np_mv")
        p.ldrb(W10, X13, SF_ALIGN); p.cmp_imm(W10, 1); p.bne(".ib_np_cs"); p.lsr_imm(X4, X4, 1)
        p.label(".ib_np_cs")
        p.ldr(X0, X21, LV_LINE_START_CMD); p.ldrh(W1, X24, SF_START_CMD)
        p.ldr(X2, X21, LV_LINE_START_LINK); p.ldrsw(X3, X25, FI_START_LK)
        p.mov_imm(X5, 0); p.bl("_lay_shift_range")

        p.label(".ib_np_mv")
        p.sub_imm(X13, X24, SF_SIZE)
        p.ldrsw(X11, X24, SF_BOX_LEFT_X); p.ldrsw(X9, X13, SF_LEFT_X)
        p.ldrsw(X12, X24, SF_BOX_TOP_Y);  p.ldr(X6, SP, 8)
        p.ldr(X7, X21, LV_LINE_H)
        p.add_imm(X8, X6, 4); p.cmp_imm(X6, 36); p.csel(X8, X6, X8, "hs")
        p.cmp(X7, X8); p.csel(X7, X8, X7, "lt")
        p.add(X10, X12, X7); p.str(X10, SP, 16)
        p.sub(X4, X9, X11); p.sub(X5, X10, X12)
        p.ldrh(W0, X24, SF_START_CMD); p.ldr(X1, STATE, ST_DRAW_CNT)
        p.ldrsw(X2, X25, FI_START_LK); p.ldr(X3, STATE, ST_LINK_CNT); p.bl("_lay_shift_range")
        p.sub_imm(X13, X24, SF_SIZE); p.ldrsw(X9, X13, SF_LEFT_X); p.ldp(X4, X6, SP, 0)
        p.add(X9, X9, X4); p.str(X9, X21, LV_CUR_X)
        p.ldr(X10, SP, 16); p.str(X10, X21, LV_CUR_Y)
        p.add_imm(X8, X6, 4); p.cmp_imm(X6, 36); p.csel(X6, X6, X8, "hs")
        p.str(X6, X21, LV_LINE_H)
        p.ldrh(W0, X24, SF_START_CMD); p.str(X0, X21, LV_LINE_START_CMD)
        p.ldrsw(X0, X25, FI_START_LK); p.str(X0, X21, LV_LINE_START_LINK)
        p.str(XZR, X21, LV_AT_LINE_START); p.mov_imm(X0, -1); p.str(X0, X21, LV_LINE_CMD_IDX)
        p.b(".chk_pos_restore")

        p.label(".ib_np_fit")
        p.str(X7, X21, LV_CUR_X); p.str(X5, X21, LV_CUR_Y)
        p.add_imm(X8, X6, 4); p.cmp_imm(X6, 36); p.csel(X6, X6, X8, "hs")
        p.ldr(X7, X21, LV_LINE_H); p.cmp(X6, X7); p.csel(X7, X6, X7, "gt")
        p.str(X7, X21, LV_LINE_H); p.str(XZR, X21, LV_AT_LINE_START)
        p.mov_imm(X0, -1); p.str(X0, X21, LV_LINE_CMD_IDX); p.b(".chk_pos_restore")

        # 3. Normal inline or block / flex-column close
        p.label(".not_inl_box")
        p.ldr(W0, X24, SF_DISP); p.cbnz(W0, ".pop_block")
        p.sub_imm(X0, X22, 1); p.bl("_lay_fi_ptr")
        p.ldrsw(X1, X25, FI_MAX_X); p.ldrsw(X2, X0, FI_MAX_X)
        p.cmp(X1, X2); p.csel(X2, X1, X2, "gt"); p.str(W2, X0, FI_MAX_X)
        # Table cell gaps: <th> tab stop +184px, <td> +14px
        p.mov(X0, X24); p.adr(X1, t_th); p.bl("strcmp"); p.cbz(X0, ".th_gap")
        p.mov(X0, X24); p.adr(X1, t_td); p.bl("strcmp"); p.cbnz(X0, ".chk_pos_restore")
        p.mov_imm(X10, 0); p.mov_imm(X11, 14); p.b(".td_adv")
        p.label(".th_gap")
        p.ldrsw(X10, X24, SF_LEFT_X); p.add_imm(X10, X10, 184); p.mov_imm(X11, 16)
        p.label(".td_adv")
        p.ldr(X0, X21, LV_AT_LINE_START); p.cbnz(X0, ".chk_pos_restore")
        p.ldr(X9, X21, LV_CUR_X); p.add(X9, X9, X11)
        p.cmp(X9, X10); p.csel(X9, X10, X9, "lt"); p.str(X9, X21, LV_CUR_X); p.b(".chk_pos_restore")

        p.label(".pop_block")
        p.ldrh(W0, X24, SF_PAD_Y); p.bl("_lay_newline")
        p.ldr(X9, X21, LV_CUR_Y); p.ldrsw(X10, X24, SF_BOX_TOP_Y)
        p.subs(X11, X9, X10); p.csel(X11, XZR, X11, "lt")
        p.ldrh(W12, X24, SF_MIN_H); p.cmp(X12, X11); p.ble(".blk_bp")
        p.sub(X2, X12, X11)
        p.ldr(W0, X24, SF_DISP); p.cmp_imm(W0, DISP_FLEX); p.bne(".blk_smh")
        p.ldrb(W0, X24, SF_FLEX_DIR); p.cmp_imm(W0, 1); p.bne(".blk_smh")
        p.ldrb(W0, X24, SF_JUSTIFY);  p.cmp_imm(W0, 1); p.bne(".blk_smh")
        p.str(X12, SP, 0)
        p.mov(X0, X24); p.mov(X1, X25); p.lsr_imm(X2, X2, 1); p.bl("_lay_shift_inner")
        p.ldr(X12, SP, 0)
        p.label(".blk_smh")
        p.mov(X11, X12); p.ldrsw(X10, X24, SF_BOX_TOP_Y); p.add(X9, X10, X11); p.str(X9, X21, LV_CUR_Y)

        p.label(".blk_bp")
        p.cmp_imm(X11, 20); p.mov_imm(X0, 20); p.csel(X11, X0, X11, "lt")
        p.mov(X0, X24); p.mov_imm(X1, -1); p.mov(X2, X11); p.bl("_lay_backpatch_wh")
        p.ldrh(W0, X24, SF_MAR_BOT); p.ldr(X9, X21, LV_CUR_Y); p.add(X9, X9, X0); p.str(X9, X21, LV_CUR_Y)

        # 4. Restore flow cursor if position: absolute / fixed
        p.label(".chk_pos_restore")
        p.ldrb(W0, X24, SF_POS); p.cbz(W0, ".pop_dec")
        p.ldrsw(X0, X25, FI_SAVE_X); p.ldrsw(X1, X25, FI_SAVE_Y); p.mov_imm(X2, 1); p.bl("_lay_reset_cur")

        p.label(".pop_dec")
        p.sub_imm(X22, X22, 1); p.str(X22, X21, LV_DEPTH)
        p.ldr(X0, X21, LV_AT_LINE_START); p.cbz(X0, ".pop_loop")
        p.bl("_lay_top_frame"); p.mov(X26, X0); p.bl("_lay_is_hflex"); p.cbnz(X0, ".pop_loop")
        p.ldrsw(X1, X26, SF_LEFT_X); p.str(X1, X21, LV_CUR_X); p.b(".pop_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26], stack_bytes=32)

    # ==================================================================
    # find_anchor_y(id_str=X0) -> X0: doc_y (>=0) or -1
    # ==================================================================
    with p.func("find_anchor_y"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0); p.ldr(X20, STATE, ST_PTR_SCRATCH)
        p.add_imm(X9, X20, LAY_VARS); p.ldr(X21, X9, LV_ANCHOR_CNT)
        p.add_imm(X20, X20, LAY_ANCHORS); p.mov_imm(X22, 0)
        p.label(".loop")
        p.cmp(X22, X21); p.bhs(".nf")
        p.add(X0, X20, X22, "lsl", 5); p.mov(X1, X19); p.bl("strcmp"); p.cbnz(X0, ".nx")
        p.add(X0, X20, X22, "lsl", 5); p.ldr(X0, X0, ANC_OFF_Y); p.b(".done")
        p.label(".nx")
        p.add_imm(X22, X22, 1); p.b(".loop")
        p.label(".nf")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # _scan_close_tag(cur=X0, end=X1, tag=X2, tlen=X3) -> X0: match_ptr or end
    # ==================================================================
    with p.func("_scan_close_tag"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2); p.mov(X22, X3)
        p.label(".lp")
        p.add(X1, X19, X22); p.add_imm(X1, X1, 2); p.cmp(X1, X20); p.bhi(".eof")
        p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord("<")); p.bne(".nx")
        p.ldrb(W1, X19, 1); p.cmp_imm(W1, ord("/")); p.bne(".nx")
        p.add_imm(X0, X19, 2); p.mov(X1, X21); p.mov(X2, X22); p.bl("memcasecmp")
        p.cbz(X0, ".hit")
        p.label(".nx")
        p.add_imm(X19, X19, 1); p.b(".lp")
        p.label(".eof")
        p.mov(X19, X20)
        p.label(".hit")
        p.mov(X0, X19)
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # _html_tokenize_range(cur=X0, end=X1)
    # ==================================================================
    with p.func("_html_tokenize_range"):
        p.prologue([X19, X20, X21, X22, X25, X26])
        p.mov(X19, X0); p.mov(X20, X1)
        p.ldr(X21, STATE, ST_PTR_SCRATCH); p.add_imm(X22, X21, LAY_VARS)

        p.label(".tok_loop")
        p.cmp(X19, X20); p.bhs(".done")

        p.ldr(X0, X22, LV_IN_STYLE); p.cbz(X0, ".chk_scr")
        p.mov(X25, X19); p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, t_style); p.mov_imm(X3, 5)
        p.bl("_scan_close_tag"); p.mov(X19, X0)
        p.mov(X0, X25); p.sub(X1, X19, X25); p.bl("css_parse_stylesheet")
        p.str(XZR, X22, LV_IN_STYLE); p.b(".sk_gt")

        p.label(".chk_scr")
        if has_js:
            p.ldr(X0, X22, LV_IN_SCRIPT); p.cbz(X0, ".not_st")
            p.mov(X25, X19); p.mov(X0, X19); p.mov(X1, X20); p.adr(X2, t_script); p.mov_imm(X3, 6)
            p.bl("_scan_close_tag"); p.mov(X19, X0); p.str(XZR, X22, LV_IN_SCRIPT)
            p.mov(X0, X25); p.sub(X1, X19, X25); p.bl("js_eval_script")
            p.cbz(X1, ".sk_gt"); p.add(X1, X0, X1); p.bl("_html_tokenize_range"); p.b(".sk_gt")

        p.label(".not_st")
        p.mov(X25, X19)
        p.label(".tx_sc")
        p.cmp(X19, X20); p.bhs(".tx_fl"); p.ldrb(W0, X19, 0); p.cmp_imm(W0, ord("<")); p.beq(".tx_fl")
        p.add_imm(X19, X19, 1); p.b(".tx_sc")
        p.label(".tx_fl")
        p.cmp(X19, X25); p.beq(".ptag"); p.mov(X0, X25); p.mov(X1, X19); p.bl("_lay_process_text")

        p.label(".ptag")
        p.cmp(X19, X20); p.bhs(".done"); p.add_imm(X19, X19, 1)
        p.cmp(X19, X20); p.bhs(".done"); p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("!")); p.beq(".bang"); p.cmp_imm(W0, ord("?")); p.beq(".sk_gt"); p.b(".ntag")

        p.label(".bang")
        p.add_imm(X1, X19, 3); p.cmp(X1, X20); p.bhs(".sk_gt")
        p.ldrb(W1, X19, 1); p.ldrb(W2, X19, 2)
        p.cmp_imm(W1, ord("-")); p.bne(".sk_gt"); p.cmp_imm(W2, ord("-")); p.bne(".sk_gt")
        p.add_imm(X19, X19, 3)
        p.label(".ce")
        p.add_imm(X1, X19, 2); p.cmp(X1, X20); p.bhs(".done")
        p.ldrb(W0, X19, 0); p.ldrb(W1, X19, 1); p.ldrb(W2, X19, 2); p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("-")); p.bne(".ce"); p.cmp_imm(W1, ord("-")); p.bne(".ce")
        p.cmp_imm(W2, ord(">")); p.bne(".ce"); p.add_imm(X19, X19, 2); p.b(".tok_loop")

        p.label(".sk_gt")
        p.cmp(X19, X20); p.bhs(".done"); p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, ord(">")); p.bne(".sk_gt"); p.b(".tok_loop")

        p.label(".ntag")
        p.mov_imm(X26, 0); p.cmp_imm(W0, ord("/")); p.bne(".rtn"); p.mov_imm(X26, 1); p.add_imm(X19, X19, 1)

        p.label(".rtn")
        p.mov_imm(X9, 0)
        p.label(".tn_lp")
        p.cmp(X19, X20); p.bhs(".tn_dn"); p.ldrb(W0, X19, 0)
        p.sub_imm(W1, W0, ord("A")); p.cmp_imm(W1, 25); p.bhi(".tn_l"); p.add_imm(W0, W0, 32); p.b(".tn_ok")
        p.label(".tn_l")
        p.sub_imm(W1, W0, ord("a")); p.cmp_imm(W1, 25); p.bls(".tn_ok")
        p.sub_imm(W1, W0, ord("0")); p.cmp_imm(W1, 9);  p.bls(".tn_ok")
        p.cmp_imm(W0, ord("-")); p.bne(".tn_dn")
        p.label(".tn_ok")
        p.cmp_imm(X9, 30); p.bhs(".tn_sk"); p.strb_reg(W0, X21, X9); p.add_imm(X9, X9, 1)
        p.label(".tn_sk")
        p.add_imm(X19, X19, 1); p.b(".tn_lp")
        p.label(".tn_dn")
        p.strb_reg(WZR, X21, X9)

        p.mov(X25, X19); p.mov_imm(W10, 0)
        p.label(".gt_sc")
        p.cmp(X19, X20); p.bhs(".gt_f"); p.ldrb(W0, X19, 0)
        p.cbnz(W10, ".inq")
        p.cmp_imm(W0, ord(">")); p.beq(".gt_f")
        p.cmp_imm(W0, ord('"')); p.beq(".sq"); p.cmp_imm(W0, ord("'")); p.bne(".gta")
        p.label(".sq")
        p.mov(W10, W0); p.b(".gta")
        p.label(".inq")
        p.cmp(W0, W10); p.bne(".gta"); p.mov_imm(W10, 0)
        p.label(".gta")
        p.add_imm(X19, X19, 1); p.b(".gt_sc")
        p.label(".gt_f")
        p.mov(X11, X19); p.cmp(X19, X20); p.bhs(".dtg"); p.add_imm(X19, X19, 1)

        p.label(".dtg")
        p.cbz(X9, ".tok_loop"); p.cbz(X26, ".do_op")
        p.mov(X0, X21); p.bl("_lay_handle_close_tag"); p.b(".tok_loop")
        p.label(".do_op")
        p.mov_imm(X3, 0); p.cmp(X11, X25); p.bls(".cop")
        p.ldrb(W0, X11, -1); p.cmp_imm(W0, ord("/")); p.cset(X3, "eq")
        p.label(".cop")
        p.mov(X0, X21); p.mov(X1, X25); p.mov(X2, X11); p.bl("_lay_handle_open_tag"); p.b(".tok_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X25, X26])

    # ==================================================================
    # html_parse_and_layout()
    # ==================================================================
    with p.func("html_parse_and_layout"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        for st_off in (
            ST_DRAW_CNT, ST_TEXT_POOL_POS, ST_LINK_CNT, ST_CSS_RULE_CNT,
            ST_CSS_VAR_CNT, ST_CSS_FETCH_CNT, ST_TITLE_LEN, ST_SCROLL_Y,
            ST_IMG_POOL_POS, ST_IMG_FETCH_CNT, ST_INP_CNT,
        ):
            p.str(XZR, STATE, st_off)
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_INP_FOCUS)
        p.ldr(X21, STATE, ST_PTR_SCRATCH); p.strb(WZR, X21, LAY_FORM_ACTION)
        p.ldr(X0, STATE, ST_PTR_TITLE); p.strb(WZR, X0, 0)
        p.mov_imm(X0, DEFAULT_DARK_BG); p.str(X0, STATE, ST_PAGE_BG)

        p.add_imm(X22, X21, LAY_VARS)
        p.mov(X0, X22); p.mov_imm(X1, 0); p.mov_imm(X2, 256); p.bl("memset")
        p.mov_imm(X0, 28); p.mov_imm(X1, 20); p.mov_imm(X2, 0); p.bl("_lay_reset_cur")
        p.mov_imm(X0, -1); p.str(X0, X22, LV_HIDDEN_DEPTH)
        p.ldr(X23, STATE, ST_WIN_W); p.str(X23, X22, LV_VIEW_W)

        p.add_imm(X24, X21, LAY_STACK_BASE)
        p.mov(X0, X24); p.mov_imm(X1, 0); p.mov_imm(X2, SF_SIZE); p.bl("memset")
        p.mov_imm(W0, DEFAULT_DARK_FG); p.str(W0, X24, SF_COLOR)
        p.mov_imm(W0, COLOR_NONE);      p.str(W0, X24, SF_BG)
        p.mov_imm(W0, 8);               p.str(W0, X24, SF_CHARW)
        p.mov_imm(W0, DISP_BLOCK);      p.str(W0, X24, SF_DISP)
        p.mov_imm(W0, 28);              p.str(W0, X24, SF_LEFT_X)
        p.sub_imm(W1, W23, 36);         p.str(W1, X24, SF_RIGHT_X)
        p.mov_imm(W0, -1); p.str(W0, X24, SF_BG_CMD); p.str(W0, X24, SF_BD_CMD)

        p.ldr(X19, STATE, ST_HTTP_BODY_PTR); p.ldr(X0, STATE, ST_HTTP_BODY_LEN); p.add(X20, X19, X0)
        p.ldr(X0, STATE, ST_CONTENT_TYPE); p.cmp_imm(X0, 1); p.bne(".do_html")
        p.mov_imm(W0, FLG_PRE); p.str(W0, X24, SF_FLAGS)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("_lay_process_text"); p.b(".fin")

        p.label(".do_html")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("_html_tokenize_range")

        p.label(".fin")
        p.mov_imm(X0, 24); p.bl("_lay_newline")
        p.ldr(X0, X22, LV_CUR_Y); p.str(X0, STATE, ST_DOC_HEIGHT)

        p.ldr(X9, STATE, ST_PTR_URL)
        p.label(".frag_sc")
        p.ldrb_post(W0, X9, 1); p.cbz(W0, ".done"); p.cmp_imm(W0, ord("#")); p.bne(".frag_sc")
        p.ldrb(W0, X9, 0); p.cbz(W0, ".done")
        p.mov(X0, X9); p.bl("find_anchor_y"); p.cmp_imm(X0, 0); p.blt(".done")
        p.ldr(X1, STATE, ST_DOC_HEIGHT); p.ldr(X2, STATE, ST_WIN_H)
        p.sub_imm(X2, X2, CHROME_TOP_H + CHROME_BOT_H)
        p.sub(X1, X1, X2); p.cmp_imm(X1, 0); p.csel(X1, XZR, X1, "lt")
        p.cmp(X0, X1); p.csel(X0, X1, X0, "gt"); p.str(X0, STATE, ST_SCROLL_Y)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # ==================================================================
    # dump_layout_summary(fd=X0)
    # ==================================================================
    s_dl_title = p.cstr("TITLE: ")
    s_dl_stats = p.cstr("\nSTATS: doc_h=")
    s_dl_cmds  = p.cstr(" cmds=")
    s_dl_links = p.cstr(" links=")
    s_dl_rules = p.cstr(" css_rules=")
    s_dl_nl    = p.cstr("\n")
    s_dl_link  = p.cstr("LINK[")
    s_dl_at    = p.cstr("]  @(")
    s_dl_cm    = p.cstr(",")
    s_dl_cl    = p.cstr(") -> ")
    s_dl_txt   = p.cstr("TEXT @(")
    s_dl_tmid  = p.cstr(") cw=")
    s_dl_tcol  = p.cstr(": ")

    with p.func("_dl_ws"):
        p.mov(X0, X19); p.b("write_cstr")

    with p.func("_dl_wu"):
        p.mov(X0, X19); p.b("write_u64")

    with p.func("dump_layout_summary"):
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X19, X0)
        def wr_s(lbl: str) -> None:
            p.adr(X1, lbl); p.bl("_dl_ws")
        def wr_u_st(off: int) -> None:
            p.ldr(X1, STATE, off); p.bl("_dl_wu")

        wr_s(s_dl_title); p.ldr(X1, STATE, ST_PTR_TITLE); p.bl("_dl_ws")
        wr_s(s_dl_stats); wr_u_st(ST_DOC_HEIGHT)
        wr_s(s_dl_cmds);  wr_u_st(ST_DRAW_CNT)
        wr_s(s_dl_links); wr_u_st(ST_LINK_CNT)
        wr_s(s_dl_rules); wr_u_st(ST_CSS_RULE_CNT); wr_s(s_dl_nl)

        p.ldr(X20, STATE, ST_PTR_DRAW_CMDS); p.ldr(X21, STATE, ST_DRAW_CNT); p.mov_imm(X22, 0)
        p.label(".cloop")
        p.cmp(X22, X21); p.bhs(".dlks")
        p.add(X23, X20, X22, "lsl", 6)
        p.ldr(W0, X23, CMD_OFF_TYPE); p.cmp_imm(W0, CMD_TEXT); p.bne(".cnx")
        wr_s(s_dl_txt);  p.ldrsw(X1, X23, CMD_OFF_X); p.bl("_dl_wu")
        wr_s(s_dl_cm);   p.ldrsw(X1, X23, CMD_OFF_Y); p.bl("_dl_wu")
        wr_s(s_dl_tmid); p.ldr(W1, X23, CMD_OFF_CHARW); p.bl("_dl_wu")
        wr_s(s_dl_tcol); p.mov(X0, X19); p.ldr(X1, X23, CMD_OFF_PTR); p.ldr(W2, X23, CMD_OFF_LEN); p.bl("write_all")
        wr_s(s_dl_nl)
        p.label(".cnx")
        p.add_imm(X22, X22, 1); p.b(".cloop")

        p.label(".dlks")
        p.ldr(X20, STATE, ST_PTR_LINKS); p.ldr(X21, STATE, ST_LINK_CNT); p.mov_imm(X22, 0)
        p.label(".lloop")
        p.cmp(X22, X21); p.bhs(".done")
        p.add(X23, X20, X22, "lsl", 8)
        wr_s(s_dl_link); p.mov(X1, X22); p.bl("_dl_wu")
        wr_s(s_dl_at);   p.ldrsw(X1, X23, LINK_OFF_X); p.bl("_dl_wu")
        wr_s(s_dl_cm);   p.ldrsw(X1, X23, LINK_OFF_Y); p.bl("_dl_wu")
        wr_s(s_dl_cl);   p.add_imm(X1, X23, LINK_OFF_HREF); p.bl("_dl_ws")
        wr_s(s_dl_nl)
        p.add_imm(X22, X22, 1); p.b(".lloop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23])
