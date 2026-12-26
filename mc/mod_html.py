"""Stage 3: Pure AArch64 machine-code HTML5 tokenizer, CSS cascade & box/word-wrap layout engine.

Parses real-world HTML5 + `<style>` CSS + inline `style=""` + HTML entities directly
into a compact 64-byte display list (`BUF_DRAW_CMDS`) and link hit-test table (`BUF_LINKS`),
with real word-wrapping, nested box backgrounds/borders/padding/margins, and document height.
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
    ST_WIN_W, ST_WIN_H, ST_HTTP_BODY_PTR, ST_HTTP_BODY_LEN, ST_CONTENT_TYPE,
    ST_DOC_HEIGHT, ST_SCROLL_Y, ST_DRAW_CNT, ST_TEXT_POOL_POS,
    ST_LINK_CNT, ST_CSS_RULE_CNT, ST_TITLE_LEN, ST_PAGE_BG, ST_IMG_POOL_POS,
    ST_INP_CNT, ST_INP_FOCUS, FORM_INP_OFF, CAP_FORM_INP,
    INP_OFF_X, INP_OFF_Y, INP_OFF_W, INP_OFF_H, INP_OFF_VLEN, INP_OFF_SUBMIT,
    INP_OFF_NAME, INP_OFF_ACTION, INP_OFF_VAL,
    ST_PTR_URL, ST_PTR_URL_INPUT, ST_PTR_TITLE, ST_PTR_SCRATCH, ST_PTR_CSS_RULES, ST_PTR_LINKS,
    ST_PTR_DRAW_CMDS, ST_PTR_TEXT_POOL,
    CAP_DRAW_CMDS, CAP_TEXT_POOL, CAP_LINKS, CAP_CSS_RULES,
    CHROME_TOP_H, CHROME_BOT_H,
)

# Display command types (64 bytes per command in BUF_DRAW_CMDS)
CMD_TEXT        = 0
CMD_FILL_RECT   = 1
CMD_BORDER_RECT = 2
CMD_HR_LINE     = 3
CMD_IMAGE       = 4

CMD_SIZE        = 64
CMD_OFF_TYPE    = 0x00  # u32
CMD_OFF_FLAGS   = 0x04  # u32
CMD_OFF_X       = 0x08  # s32
CMD_OFF_Y       = 0x0C  # s32
CMD_OFF_W       = 0x10  # s32
CMD_OFF_H       = 0x14  # s32
CMD_OFF_FG      = 0x18  # u32
CMD_OFF_BG      = 0x1C  # u32
CMD_OFF_PTR     = 0x20  # u64
CMD_OFF_LEN     = 0x28  # u32
CMD_OFF_CHARW   = 0x2C  # u32 (8, 10, 12, 16; char_h = char_w * 2)
CMD_OFF_LINKIDX = 0x30  # s32 (-1 or index into BUF_LINKS)
CMD_OFF_EXTRA   = 0x34  # u32 (border_w or img_h)

# Text/style flags (ordered so common pairs are single ARMv8 bitmask immediates!)
FLG_BOLD        = 1 << 0
FLG_ITALIC      = 1 << 1
FLG_UNDERLINE   = 1 << 2
FLG_LINK        = 1 << 3
FLG_CODE        = 1 << 4
FLG_PRE         = 1 << 5
FLG_LIST_OL     = 1 << 6

# Link entry (256 bytes each in BUF_LINKS)
LINK_SIZE       = 256
LINK_OFF_X      = 0x00  # s32
LINK_OFF_Y      = 0x04  # s32
LINK_OFF_W      = 0x08  # s32
LINK_OFF_H      = 0x0C  # s32
LINK_OFF_HREF   = 0x10  # char[240]

# CSS rule entry (128 bytes each in BUF_CSS_RULES)
RULE_SIZE       = 128
RULE_OFF_SEL    = 0x00  # char[48]
RULE_OFF_MASK   = 0x30  # u32
RULE_OFF_COLOR  = 0x34  # u32
RULE_OFF_BG     = 0x38  # u32
RULE_OFF_FSIZE  = 0x3C  # u32 (px)
RULE_OFF_MAR_Y  = 0x40  # u32
RULE_OFF_MAR_X  = 0x44  # u32 (0xFFFF = auto)
RULE_OFF_PAD_Y  = 0x48  # u32
RULE_OFF_PAD_X  = 0x4C  # u32
RULE_OFF_BDCOL  = 0x50  # u32
RULE_OFF_BDW    = 0x54  # u32
RULE_OFF_DISP   = 0x58  # u32 (0=inline, 1=block, 2=none)
RULE_OFF_ALIGN  = 0x5C  # u32 (0=left, 1=center)
RULE_OFF_WIDTH  = 0x60  # u32 (px)
RULE_OFF_BOLD   = 0x64  # u32

CSS_M_COLOR     = 1 << 0
CSS_M_BG        = 1 << 1
CSS_M_FSIZE     = 1 << 2
CSS_M_MAR_Y     = 1 << 3
CSS_M_MAR_X     = 1 << 4
CSS_M_PAD_Y     = 1 << 5
CSS_M_PAD_X     = 1 << 6
CSS_M_BD        = 1 << 7
CSS_M_DISP      = 1 << 8
CSS_M_ALIGN     = 1 << 9
CSS_M_WIDTH     = 1 << 10
CSS_M_BOLD      = 1 << 11

# Layout scratch workspace inside BUF_SCRATCH (64 KB):
#   +0x0000 .. +0x0FFF : temp strings / tag name / attr value / href / class / id
#   +0x1000 .. +0x27FF : style stack (64 frames * 96 bytes = 6144 bytes)
#   +0x2800 .. +0x28FF : active_href[256]
#   +0x2900 .. +0x29FF : cur_style_props (128 bytes temp rule struct for matched CSS + inline style)
#   +0x2A00 .. +0x31FF : cur_line_buf (2048 bytes word-wrap line accumulator)
#   +0x3200 .. +0x32FF : layout engine local vars struct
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
LAY_FORM_ACTION = 0x0718   # 96 B (persists across <form>...</form>)
LAY_ACT_ATTR    = 0x0778   # 96 B (current tag action= attribute)
LAY_METHOD_BUF  = 0x07D8   # 16 B (current tag method= attribute)
LAY_STACK_BASE  = 0x1000   # 64 * 96 bytes
LAY_ACTIVE_HREF = 0x2800   # 256 B
LAY_TEMP_PROPS  = 0x2900   # 128 B
LAY_WORD_BUF    = 0x2A00   # 1024 B decoded word/text chunk
LAY_VARS        = 0x3200   # 256 B engine state
LAY_ANCHORS     = 0x4000   # 512 * 32 B = 16 KB HTML id="..." anchor table (0x4000..0x7FFF)
CAP_ANCHORS     = 512
ANC_SIZE        = 32       # +0: char id[24], +24: s64 y
ANC_OFF_Y       = 24

# Offsets inside LAY_VARS (accessed via X26 = BUF_SCRATCH + LAY_VARS)
LV_CUR_X        = 0x00  # s64
LV_CUR_Y        = 0x08  # s64
LV_LINE_H       = 0x10  # s64 current line height
LV_DEPTH        = 0x18  # s64 stack depth (0..63)
LV_IN_TITLE     = 0x20  # u64
LV_IN_STYLE     = 0x28  # u64
LV_HIDDEN_DEPTH = 0x30  # s64 (-1 if visible, else depth where hidden started)
LV_NEED_SPACE   = 0x38  # u64 (1 if pending collapsible space)
LV_AT_LINE_START = 0x40 # u64 (1 if cursor is at start of line)
LV_LINE_CMD_IDX = 0x48  # s64 (-1 or last TEXT cmd index on current line to merge!)
LV_LINE_FG      = 0x50  # u64
LV_LINE_FLAGS   = 0x58  # u64
LV_LINE_CHARW   = 0x60  # u64
LV_LINE_LINK    = 0x68  # s64
LV_IS_LIGHT_PG  = 0x70  # u64 (1 if page bg is light, so default text becomes dark!)
LV_VIEW_W       = 0x78  # u64 viewport width for layout
LV_STYLE_START  = 0x80  # ptr to start of <style> contents
LV_IN_SCRIPT    = 0x88  # u64 (1 when capturing inline <script> for JS VM!)
LV_ANCHOR_CNT   = 0x90  # u64 count of recorded id="..." anchors
LV_SRC_PTR      = 0x98  # raw ptr to current tag's src="..." value (zero truncation!)
LV_SRC_LEN      = 0xA0  # raw len of current tag's src="..." value
LV_FORM_POST    = 0xA8  # u64 1 if enclosing <form method="post">

# Style stack frame (96 bytes each at LAY_STACK_BASE + depth*96)
SF_SIZE         = 96
SF_TAG          = 0x00  # char[16]
SF_COLOR        = 0x10  # u32
SF_BG           = 0x14  # u32 (0xFF000000 = transparent)
SF_CHARW        = 0x18  # u32
SF_FLAGS        = 0x1C  # u32
SF_DISP         = 0x20  # u32 (0=inline, 1=block, 2=none, 3=flex)
SF_LEFT_X       = 0x24  # s32
SF_RIGHT_X      = 0x28  # s32
SF_BOX_TOP_Y    = 0x2C  # s32
SF_BG_CMD       = 0x30  # s32 (-1 or draw cmd idx)
SF_BD_CMD       = 0x34  # s32 (-1 or draw cmd idx)
SF_PAD_Y        = 0x38  # u32
SF_MAR_Y        = 0x3C  # u32
SF_LIST_CNT     = 0x40  # u32
SF_ALIGN        = 0x44  # u32
SF_LINK_ACTIVE  = 0x48  # u32
SF_BD_W         = 0x4C  # u32
SF_BD_COL       = 0x50  # u32
SF_FLEX_CUR_X   = 0x54  # s32 (for display:flex parent: next child X)
SF_FLEX_MAX_Y   = 0x58  # s32 (for display:flex parent: tallest child bottom Y)
SF_FLEX_ROW_Y   = 0x5C  # s32 (for display:flex parent: current flex row top Y)

COLOR_NONE      = 0xFF000000
DEFAULT_DARK_BG = 0x000F172A
DEFAULT_DARK_FG = 0x00E2E8F0
DEFAULT_DARK_LK = 0x0038BDF8
DEFAULT_LITE_FG = 0x001E293B
DEFAULT_LITE_LK = 0x001D4ED8


def emit_html_css(p: Program, has_img: bool = False, has_js: bool = False) -> None:
    """Emit CSS parser, HTML5 tokenizer, entity decoder, and box/word-wrap layout engine."""

    # Named CSS colors table: array of (name_str, rgb) emitted via simple comparisons
    named_colors = [
        ("white",       0xFFFFFF),
        ("black",       0x000000),
        ("red",         0xEF4444),
        ("green",       0x22C55E),
        ("blue",        0x3B82F6),
        ("gray",        0x6B7280),
        ("grey",        0x6B7280),
        ("silver",      0xCBD5E1),
        ("yellow",      0xEAB308),
        ("orange",      0xF97316),
        ("purple",      0xA855F7),
        ("cyan",        0x06B6D4),
        ("navy",        0x1E3A8A),
        ("teal",        0x14B8A6),
        ("maroon",      0x991B1B),
        ("lightgray",   0xE5E7EB),
        ("lightgrey",   0xE5E7EB),
        ("darkgray",    0x374151),
        ("transparent", COLOR_NONE),
    ]
    # Packed table-driven named CSS colors: 16 bytes each (u8 len, char[11] name, u32le rgb) + zero sentinel!
    color_tbl = bytearray()
    for name, rgb in named_colors:
        nb = name.encode("ascii")
        assert len(nb) <= 11
        color_tbl += bytes([len(nb)]) + nb.ljust(11, b"\x00") + struct.pack("<I", rgb)
    color_tbl += bytes(16)
    lbl_color_tbl = p.rodata(bytes(color_tbl), align=4, name="css_named_colors", dedup=False)

    s_rgb_pfx = p.cstr("rgb(")

    # CSS property names
    p_color      = p.cstr("color")
    p_bgcolor    = p.cstr("background-color")
    p_bg         = p.cstr("background")
    p_fsize      = p.cstr("font-size")
    p_fweight    = p.cstr("font-weight")
    p_margin     = p.cstr("margin")
    p_mar_t      = p.cstr("margin-top")
    p_mar_b      = p.cstr("margin-bottom")
    p_mar_l      = p.cstr("margin-left")
    p_padding    = p.cstr("padding")
    p_pad_t      = p.cstr("padding-top")
    p_pad_l      = p.cstr("padding-left")
    p_border     = p.cstr("border")
    p_bd_col     = p.cstr("border-color")
    p_display    = p.cstr("display")
    p_talign     = p.cstr("text-align")
    p_width      = p.cstr("width")
    p_maxwidth   = p.cstr("max-width")
    p_bold       = p.cstr("bold")
    p_none       = p.cstr("none")
    p_flex       = p.cstr("flex")
    p_block      = p.cstr("block")
    p_inline     = p.cstr("inline")
    p_center     = p.cstr("center")
    p_auto       = p.cstr("auto")

    # HTML entities table
    entities = [
        ("amp",   ord("&")),
        ("lt",    ord("<")),
        ("gt",    ord(">")),
        ("quot",  ord('"')),
        ("apos",  ord("'")),
        ("nbsp",  ord(" ")),
        ("mdash", ord("-")),
        ("ndash", ord("-")),
        ("bull",  ord("*")),
        ("middot", ord("*")),
        ("copy",  ord("c")),
        ("raquo", ord(">")),
        ("laquo", ord("<")),
        ("rsaquo", ord(">")),
        ("lsaquo", ord("<")),
        ("hellip", ord(".")),
        ("rsquo", ord("'")),
        ("lsquo", ord("'")),
        ("rdquo", ord('"')),
        ("ldquo", ord('"')),
        ("trade", ord("T")),
    ]
    # Packed table-driven HTML entities: 8 bytes each (u8 len, u8 ch, char[6] name) + zero sentinel!
    ent_tbl = bytearray()
    for name, ch in entities:
        nb = name.encode("ascii")
        assert len(nb) <= 6
        ent_tbl += bytes([len(nb), ch]) + nb.ljust(6, b"\x00")
    ent_tbl += bytes(8)
    lbl_ent_tbl = p.rodata(bytes(ent_tbl), align=4, name="html_named_entities", dedup=False)

    # Double-NUL-terminated tag lists for compact table-driven matching
    lbl_void_tags   = p.rodata(b"meta\0link\0area\0base\0col\0wbr\0source\0\0", align=1)
    lbl_hidden_tags = p.rodata(b"head\0script\0noscript\0svg\0template\0\0", align=1)
    lbl_block_divs  = p.rodata(b"div\0section\0article\0main\0header\0footer\0nav\0aside\0form\0center\0dl\0\0", align=1)
    lbl_ac_same     = p.rodata(b"li\0p\0tr\0td\0th\0\0", align=1)

    # HTML tag & attribute names
    t_html       = p.cstr("html")
    t_head       = p.cstr("head")
    t_title      = p.cstr("title")
    t_style      = p.cstr("style")
    t_script     = p.cstr("script")
    t_noscript   = p.cstr("noscript")
    t_svg        = p.cstr("svg")
    t_template   = p.cstr("template")
    t_body       = p.cstr("body")
    t_h1         = p.cstr("h1")
    t_h2         = p.cstr("h2")
    t_h3         = p.cstr("h3")
    t_h4         = p.cstr("h4")
    t_h5         = p.cstr("h5")
    t_h6         = p.cstr("h6")
    t_p          = p.cstr("p")
    t_div        = p.cstr("div")
    t_section    = p.cstr("section")
    t_article    = p.cstr("article")
    t_main       = p.cstr("main")
    t_header     = p.cstr("header")
    t_footer     = p.cstr("footer")
    t_nav        = p.cstr("nav")
    t_aside      = p.cstr("aside")
    t_form       = p.cstr("form")
    t_center     = p.cstr("center")
    t_ul         = p.cstr("ul")
    t_ol         = p.cstr("ol")
    t_li         = p.cstr("li")
    t_pre        = p.cstr("pre")
    t_code       = p.cstr("code")
    t_blockquote = p.cstr("blockquote")
    t_table      = p.cstr("table")
    t_tr         = p.cstr("tr")
    t_td         = p.cstr("td")
    t_th         = p.cstr("th")
    t_a          = p.cstr("a")
    t_b          = p.cstr("b")
    t_strong     = p.cstr("strong")
    t_i          = p.cstr("i")
    t_em         = p.cstr("em")
    t_u          = p.cstr("u")
    t_mark       = p.cstr("mark")
    t_span       = p.cstr("span")
    t_br         = p.cstr("br")
    t_hr         = p.cstr("hr")
    t_img        = p.cstr("img")
    t_meta       = p.cstr("meta")
    t_link       = p.cstr("link")
    t_input      = p.cstr("input")
    t_area       = p.cstr("area")
    t_base       = p.cstr("base")
    t_col        = p.cstr("col")
    t_wbr        = p.cstr("wbr")
    t_source     = p.cstr("source")
    t_dt         = p.cstr("dt")
    t_dd         = p.cstr("dd")
    t_dl         = p.cstr("dl")

    a_href       = p.cstr("href")
    a_style      = p.cstr("style")
    a_class      = p.cstr("class")
    a_id         = p.cstr("id")
    a_bgcolor    = p.cstr("bgcolor")
    a_alt        = p.cstr("alt")
    a_src        = p.cstr("src")
    a_action     = p.cstr("action")
    a_name       = p.cstr("name")
    a_type       = p.cstr("type")
    a_value      = p.cstr("value")
    a_placeholder = p.cstr("placeholder")
    a_method     = p.cstr("method")
    t_form       = p.cstr("form")
    v_post       = p.cstr("post")
    v_submit     = p.cstr("submit")
    v_button     = p.cstr("button")
    v_hidden     = p.cstr("hidden")
    v_checkbox   = p.cstr("checkbox")
    v_radio      = p.cstr("radio")
    s_def_search = p.cstr("Search")
    s_def_q      = p.cstr("q")

    s_bullet     = p.cstr("* ")
    s_dotsp      = p.cstr(". ")
    s_img_open   = p.cstr("[IMG: ")
    s_img_close  = p.cstr("]")

    # ==================================================================
    # _in_tag_list(tag=X0, nul_list=X1) -> X0: 1 if tag in double-NUL list, else 0
    # ==================================================================
    with p.func("_in_tag_list"):
        p.prologue([X19, X20])
        p.mov(X19, X0); p.mov(X20, X1)
        p.label(".loop")
        p.ldrb(W0, X20, 0); p.cbz(W0, ".no")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("strcmp")
        p.cbz(X0, ".yes")
        p.mov(X0, X20); p.bl("strlen")
        p.add(X20, X20, X0); p.add_imm(X20, X20, 1)
        p.b(".loop")
        p.label(".yes")
        p.mov_imm(X0, 1); p.b(".done")
        p.label(".no")
        p.mov_imm(X0, 0)
        p.label(".done")
        p.epilogue([X19, X20])

    # ==================================================================
    # parse_css_color(ptr=X0, len=X1) -> X0: 0x00RRGGBB (or COLOR_NONE), X1: 1=ok 0=fail
    # Supports #RRGGBB, #RGB, rgb(r,g,b), and 19 standard CSS color names.
    # ==================================================================
    with p.func("parse_css_color"):
        p.prologue([X19, X20, X21])
        p.mov(X19, X0)
        p.mov(X20, X1)
        # Trim leading spaces
        p.label(".ltrim")
        p.cbz(X20, ".fail")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.bhi(".chk_hash")
        p.add_imm(X19, X19, 1)
        p.sub_imm(X20, X20, 1)
        p.b(".ltrim")

        # 1. Hex color #RGB or #RRGGBB
        p.label(".chk_hash")
        p.cmp_imm(W0, ord("#"))
        p.bne(".chk_rgb")
        p.add_imm(X0, X19, 1)
        p.sub_imm(X1, X20, 1)
        p.bl("parse_hex_u64")          # X0=val, X1=digits
        p.cmp_imm(X1, 6)
        p.bne(".try_hex3")
        p.and_imm(X0, X0, 0xFFFFFF)
        p.mov_imm(X1, 1)
        p.b(".done")
        p.label(".try_hex3")
        p.cmp_imm(X1, 3)
        p.bne(".fail")
        # Expand 0xRGB -> 0xRRGGBB
        p.ubfx(X2, X0, 8, 4)           # R
        p.ubfx(X3, X0, 4, 4)           # G
        p.and_imm(X4, X0, 0xF)         # B
        p.orr(X2, X2, X2, "lsl", 4)    # RR
        p.orr(X3, X3, X3, "lsl", 4)    # GG
        p.orr(X4, X4, X4, "lsl", 4)    # BB
        p.lsl_imm(X0, X2, 16)
        p.orr(X0, X0, X3, "lsl", 8)
        p.orr(X0, X0, X4)
        p.mov_imm(X1, 1)
        p.b(".done")

        # 2. rgb(r, g, b)
        p.label(".chk_rgb")
        p.cmp_imm(X20, 6)
        p.blo(".chk_names")
        p.mov(X0, X19)
        p.adr(X1, s_rgb_pfx)
        p.mov_imm(X2, 4)
        p.bl("memcasecmp")
        p.cbnz(X0, ".chk_names")
        p.add_imm(X19, X19, 4)
        p.sub_imm(X20, X20, 4)
        p.mov_imm(X21, 0)              # packed rgb
        # Parse 3 decimal channels
        for ch_i in range(3):
            p.label(f".rgb_s{ch_i}")
            p.cbz(X20, ".fail")
            p.ldrb(W0, X19, 0)
            p.sub_imm(W1, W0, ord("0"))
            p.cmp_imm(W1, 9)
            p.bls(f".rgb_n{ch_i}")
            p.add_imm(X19, X19, 1)
            p.sub_imm(X20, X20, 1)
            p.b(f".rgb_s{ch_i}")
            p.label(f".rgb_n{ch_i}")
            p.mov(X0, X19)
            p.mov(X1, X20)
            p.bl("atoi_u64")
            p.cbz(X1, ".fail")
            p.cmp_imm(X0, 255)
            p.mov_imm(X2, 255)
            p.csel(X0, X2, X0, "hi")
            p.lsl_imm(X21, X21, 8)
            p.orr(X21, X21, X0)
            p.add(X19, X19, X1)
            p.sub(X20, X20, X1)
        p.mov(X0, X21)
        p.mov_imm(X1, 1)
        p.b(".done")

        # 3. Named colors (word-bounded)
        p.label(".chk_names")
        # Measure alpha word length at X19 -> X21
        p.mov_imm(X21, 0)
        p.label(".nw_loop")
        p.cmp(X21, X20)
        p.bhs(".nw_done")
        p.ldrb_reg(W0, X19, X21)
        p.orr_imm(W1, W0, 0x20)
        p.sub_imm(W1, W1, ord("a"))
        p.cmp_imm(W1, 25)
        p.bhi(".nw_done")
        p.add_imm(X21, X21, 1)
        p.b(".nw_loop")
        p.label(".nw_done")
        p.cbz(X21, ".fail")

        p.adr(X9, lbl_color_tbl)
        p.label(".nc_loop")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".fail")
        p.cmp(X21, X10); p.bne(".nc_next")
        p.mov(X0, X19); p.add_imm(X1, X9, 1); p.mov(X2, X10)
        p.bl("memcasecmp")
        p.cbnz(X0, ".nc_next")
        p.ldr(W0, X9, 12); p.mov_imm(X1, 1); p.b(".done")
        p.label(".nc_next")
        p.add_imm(X9, X9, 16); p.b(".nc_loop")

        p.label(".fail")
        p.mov_imm(X0, 0)
        p.mov_imm(X1, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21])

    # ==================================================================
    # parse_css_len(ptr=X0, len=X1) -> X0: pixels (u64), X1: bytes consumed (0=fail)
    # Supports px, em (*16), rem (*16), pt (*4/3), bare number; handles decimal like 1.5em!
    # ==================================================================
    with p.func("parse_css_len"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)
        p.mov(X20, X1)
        p.label(".skip_sp")
        p.cbz(X20, ".fail")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.bhi(".parse_int")
        p.add_imm(X19, X19, 1)
        p.sub_imm(X20, X20, 1)
        p.b(".skip_sp")

        p.label(".parse_int")
        p.mov(X0, X19)
        p.mov(X1, X20)
        p.bl("atoi_u64")
        p.cbz(X1, ".fail")
        p.mov(X21, X0)                 # integer part
        p.add(X19, X19, X1)
        p.sub(X20, X20, X1)
        p.mov_imm(X22, 0)              # fractional tenth (0..9)

        # Optional ".d"
        p.cbz(X20, ".chk_unit")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("."))
        p.bne(".chk_unit")
        p.add_imm(X19, X19, 1)
        p.sub_imm(X20, X20, 1)
        p.cbz(X20, ".chk_unit")
        p.ldrb(W0, X19, 0)
        p.sub_imm(W1, W0, ord("0"))
        p.cmp_imm(W1, 9)
        p.bhi(".chk_unit")
        p.mov(X22, X1)
        # Skip remaining fraction digits
        p.label(".skip_frac")
        p.cbz(X20, ".chk_unit")
        p.ldrb(W0, X19, 0)
        p.sub_imm(W1, W0, ord("0"))
        p.cmp_imm(W1, 9)
        p.bhi(".chk_unit")
        p.add_imm(X19, X19, 1)
        p.sub_imm(X20, X20, 1)
        p.b(".skip_frac")

        p.label(".chk_unit")
        p.cbz(X20, ".ret_px")
        p.ldrb(W0, X19, 0)
        p.orr_imm(W0, W0, 0x20)
        p.cmp_imm(W0, ord("e"))        # em
        p.beq(".is_em")
        p.cmp_imm(W0, ord("r"))        # rem
        p.beq(".is_em")
        p.cmp_imm(W0, ord("%"))        # % -> rough 16px * pct/100 or leave small
        p.beq(".is_pct")
        p.b(".ret_px")

        p.label(".is_em")
        # px = int*16 + (tenth*16)/10
        p.lsl_imm(X21, X21, 4)
        p.lsl_imm(X1, X22, 4)
        p.mov_imm(X2, 10)
        p.udiv(X1, X1, X2)
        p.add(X21, X21, X1)
        p.b(".ret_px")

        p.label(".is_pct")
        # Treat percent as ~16px * val / 100 (capped nicely for font-size)
        p.lsl_imm(X21, X21, 4)
        p.mov_imm(X2, 100)
        p.udiv(X21, X21, X2)

        p.label(".ret_px")
        p.mov(X0, X21)
        p.mov_imm(X1, 1)
        p.b(".done")

        p.label(".fail")
        p.mov_imm(X0, 0)
        p.mov_imm(X1, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # css_apply_decl_block(ptr=X0, len=X1, rule_out=X2)
    # Parses semicolon-separated `prop: val;` declarations into a 128-byte RULE struct!
    # Used for BOTH `<style>` rules and inline `style="..."` attributes!
    # ==================================================================
    with p.func("css_apply_decl_block"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0)                 # cur
        p.add(X20, X0, X1)             # end
        p.mov(X21, X2)                 # rule struct ptr

        p.label(".decl_loop")
        # Skip whitespace and ';'
        p.label(".skip_pre")
        p.cmp(X19, X20)
        p.bhs(".done")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.bls(".sp_adv")
        p.cmp_imm(W0, ord(";"))
        p.bne(".got_pstart")
        p.label(".sp_adv")
        p.add_imm(X19, X19, 1)
        p.b(".skip_pre")

        # Skip /* ... */ comments
        p.label(".got_pstart")
        p.cmp_imm(W0, ord("/"))
        p.bne(".scan_colon")
        p.add_imm(X1, X19, 1)
        p.cmp(X1, X20)
        p.bhs(".scan_colon")
        p.ldrb(W1, X19, 1)
        p.cmp_imm(W1, ord("*"))
        p.bne(".scan_colon")
        p.add_imm(X19, X19, 2)
        p.label(".cmt_skip")
        p.add_imm(X1, X19, 1)
        p.cmp(X1, X20)
        p.bhs(".done")
        p.ldrb(W0, X19, 0)
        p.ldrb(W1, X19, 1)
        p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("*"))
        p.bne(".cmt_skip")
        p.cmp_imm(W1, ord("/"))
        p.bne(".cmt_skip")
        p.add_imm(X19, X19, 1)
        p.b(".decl_loop")

        # Scan property name up to ':' or ';'
        p.label(".scan_colon")
        p.mov(X22, X19)                # prop start
        p.label(".sc_loop")
        p.cmp(X19, X20)
        p.bhs(".done")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(":"))
        p.beq(".got_colon")
        p.cmp_imm(W0, ord(";"))
        p.beq(".skip_bad")
        p.add_imm(X19, X19, 1)
        p.b(".sc_loop")
        p.label(".skip_bad")
        p.add_imm(X19, X19, 1)
        p.b(".decl_loop")

        p.label(".got_colon")
        p.sub(X23, X19, X22)           # X23 = prop len
        # Trim trailing spaces on prop name
        p.label(".ptrim")
        p.cbz(X23, ".skip_bad")
        p.sub_imm(X1, X23, 1)
        p.ldrb_reg(W0, X22, X1)
        p.cmp_imm(W0, ord(" "))
        p.bhi(".scan_val")
        p.sub_imm(X23, X23, 1)
        p.b(".ptrim")

        # Scan value from X19+1 to ';' or end
        p.label(".scan_val")
        p.add_imm(X19, X19, 1)
        p.label(".v_ltrim")
        p.cmp(X19, X20)
        p.bhs(".done")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.bhi(".v_start")
        p.add_imm(X19, X19, 1)
        p.b(".v_ltrim")

        p.label(".v_start")
        p.mov(X24, X19)                # val start
        p.label(".v_loop")
        p.cmp(X19, X20)
        p.bhs(".v_end")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(";"))
        p.beq(".v_end")
        p.add_imm(X19, X19, 1)
        p.b(".v_loop")
        p.label(".v_end")
        p.sub(X25, X19, X24)           # X25 = val len
        # Trim trailing whitespace on value
        p.label(".v_rtrim")
        p.cbz(X25, ".decl_loop")
        p.sub_imm(X1, X25, 1)
        p.ldrb_reg(W0, X24, X1)
        p.cmp_imm(W0, ord(" "))
        p.bhi(".dispatch_prop")
        p.sub_imm(X25, X25, 1)
        p.b(".v_rtrim")

        p.label(".dispatch_prop")
        # Helper macro in Python to check property match (X22, X23)
        def check_prop(plbl: str, plen: int, target: str) -> None:
            skip = p.fresh("np")
            p.cmp_imm(X23, plen)
            p.bne(skip)
            p.mov(X0, X22)
            p.adr(X1, plbl)
            p.mov_imm(X2, plen)
            p.bl("memcasecmp")
            p.cbz(X0, target)
            p.label(skip)

        check_prop(p_color,    5,  ".do_color")
        check_prop(p_bgcolor, 16,  ".do_bg")
        check_prop(p_bg,      10,  ".do_bg")
        check_prop(p_fsize,    9,  ".do_fsize")
        check_prop(p_fweight, 11,  ".do_fweight")
        check_prop(p_margin,   6,  ".do_margin")
        check_prop(p_mar_t,   10,  ".do_mar_y")
        check_prop(p_mar_b,   13,  ".do_mar_y")
        check_prop(p_mar_l,   11,  ".do_mar_x")
        check_prop(p_padding,  7,  ".do_padding")
        check_prop(p_pad_t,   11,  ".do_pad_y")
        check_prop(p_pad_l,   12,  ".do_pad_x")
        check_prop(p_border,   6,  ".do_border")
        check_prop(p_bd_col,  12,  ".do_bd_col")
        check_prop(p_display,  7,  ".do_display")
        check_prop(p_talign,  10,  ".do_align")
        check_prop(p_width,    5,  ".do_width")
        check_prop(p_maxwidth, 9,  ".do_width")
        p.b(".decl_loop")

        # --- color ---
        p.label(".do_color")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_color")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_COLOR)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_COLOR)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- background / background-color ---
        p.label(".do_bg")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_color")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_BG)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_BG)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- font-size ---
        p.label(".do_fsize")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_FSIZE)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_FSIZE)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- font-weight ---
        p.label(".do_fweight")
        p.cmp_imm(X25, 4)
        p.blo(".fw_num")
        p.mov(X0, X24); p.adr(X1, p_bold); p.mov_imm(X2, 4); p.bl("memcasecmp")
        p.cbnz(X0, ".fw_num")
        p.mov_imm(W0, 1)
        p.b(".fw_set")
        p.label(".fw_num")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("atoi_u64")
        p.cbz(X1, ".decl_loop")
        p.cmp_imm(X0, 600)
        p.cset(W0, "hs")
        p.label(".fw_set")
        p.str(W0, X21, RULE_OFF_BOLD)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_BOLD)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- margin (1 or 2 values, e.g. "auto", "5em auto", or "12px") ---
        p.label(".do_margin")
        p.cmp_imm(X25, 4); p.blo(".m_len1")
        p.mov(X0, X24); p.adr(X1, p_auto); p.mov_imm(X2, 4); p.bl("memcasecmp")
        p.cbnz(X0, ".m_len1")
        p.mov_imm(W0, 0xFFFF)
        p.str(W0, X21, RULE_OFF_MAR_X)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_MAR_X)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")
        p.label(".m_len1")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_MAR_Y)
        p.str(W0, X21, RULE_OFF_MAR_X)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_MAR_Y | CSS_M_MAR_X)
        p.str(W2, X21, RULE_OFF_MASK)
        # Check if second token after space is "auto" or another length! (Use callee-saved X24=cur, X25=end!)
        p.add(X25, X24, X25)
        p.label(".m_sp1")
        p.cmp(X24, X25); p.bhs(".decl_loop")
        p.ldrb(W5, X24, 0)
        p.cmp_imm(W5, ord(" ")); p.beq(".m_sp2")
        p.add_imm(X24, X24, 1); p.b(".m_sp1")
        p.label(".m_sp2")
        p.cmp(X24, X25); p.bhs(".decl_loop")
        p.ldrb(W5, X24, 0)
        p.cmp_imm(W5, ord(" ")); p.bhi(".m_tok2")
        p.add_imm(X24, X24, 1); p.b(".m_sp2")
        p.label(".m_tok2")
        p.sub(X5, X25, X24)
        p.cmp_imm(X5, 4); p.blo(".m_t2len")
        p.mov(X0, X24); p.adr(X1, p_auto); p.mov_imm(X2, 4); p.bl("memcasecmp")
        p.cbnz(X0, ".m_t2len")
        p.mov_imm(W0, 0xFFFF)          # sentinel for margin-x: auto (center box!)
        p.str(W0, X21, RULE_OFF_MAR_X)
        p.b(".decl_loop")
        p.label(".m_t2len")
        p.mov(X0, X24); p.sub(X1, X25, X24); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_MAR_X)
        p.b(".decl_loop")

        p.label(".do_mar_y")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_MAR_Y)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_MAR_Y)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        p.label(".do_mar_x")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_MAR_X)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_MAR_X)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- padding ---
        p.label(".do_padding")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_PAD_Y)
        p.str(W0, X21, RULE_OFF_PAD_X)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_PAD_Y | CSS_M_PAD_X)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        p.label(".do_pad_y")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_PAD_Y)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_PAD_Y)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        p.label(".do_pad_x")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_PAD_X)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_PAD_X)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- border (e.g. "2px solid #38bdf8") ---
        p.label(".do_border")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_BDW)
        p.mov_imm(W2, 0x64748B)        # default slate border color
        p.str(W2, X21, RULE_OFF_BDCOL)
        # Scan tokens in X24..X24+X25 for a color (callee-saved X24=cur, X25=end!)
        p.add(X25, X24, X25)
        p.label(".bd_scan")
        p.cmp(X24, X25); p.bhs(".bd_done")
        p.ldrb(W0, X24, 0)
        p.cmp_imm(W0, ord(" ")); p.bhi(".bd_try")
        p.add_imm(X24, X24, 1); p.b(".bd_scan")
        p.label(".bd_try")
        p.mov(X0, X24); p.sub(X1, X25, X24); p.bl("parse_css_color")
        p.cbz(X1, ".bd_next")
        p.str(W0, X21, RULE_OFF_BDCOL)
        p.b(".bd_done")
        p.label(".bd_next")
        p.cmp(X24, X25); p.bhs(".bd_done")
        p.ldrb_post(W0, X24, 1)
        p.cmp_imm(W0, ord(" ")); p.bne(".bd_next")
        p.b(".bd_scan")
        p.label(".bd_done")
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_BD)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        p.label(".do_bd_col")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_color")
        p.cbz(X1, ".decl_loop")
        p.str(W0, X21, RULE_OFF_BDCOL)
        p.ldr(W2, X21, RULE_OFF_BDW)
        p.cbnz(W2, ".bdc_m")
        p.mov_imm(W2, 1)
        p.str(W2, X21, RULE_OFF_BDW)
        p.label(".bdc_m")
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_BD)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- display ---
        p.label(".do_display")
        p.cmp_imm(X25, 4); p.blo(".decl_loop")
        p.mov(X0, X24); p.adr(X1, p_none); p.mov_imm(X2, 4); p.bl("memcasecmp")
        p.cbnz(X0, ".disp_flex")
        p.mov_imm(W0, 2); p.b(".disp_set")
        p.label(".disp_flex")
        p.mov(X0, X24); p.adr(X1, p_flex); p.mov_imm(X2, 4); p.bl("memcasecmp")
        p.cbnz(X0, ".disp_blk")
        p.mov_imm(W0, 3); p.b(".disp_set")
        p.label(".disp_blk")
        p.cmp_imm(X25, 5); p.blo(".decl_loop")
        p.mov(X0, X24); p.adr(X1, p_block); p.mov_imm(X2, 5); p.bl("memcasecmp")
        p.cbnz(X0, ".disp_inl")
        p.mov_imm(W0, 1); p.b(".disp_set")
        p.label(".disp_inl")
        p.cmp_imm(X25, 6); p.blo(".decl_loop")
        p.mov(X0, X24); p.adr(X1, p_inline); p.mov_imm(X2, 6); p.bl("memcasecmp")
        p.cbnz(X0, ".decl_loop")
        p.mov_imm(W0, 0)
        p.label(".disp_set")
        p.str(W0, X21, RULE_OFF_DISP)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_DISP)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- text-align ---
        p.label(".do_align")
        p.cmp_imm(X25, 6); p.blo(".decl_loop")
        p.mov(X0, X24); p.adr(X1, p_center); p.mov_imm(X2, 6); p.bl("memcasecmp")
        p.cbnz(X0, ".decl_loop")
        p.mov_imm(W0, 1)
        p.str(W0, X21, RULE_OFF_ALIGN)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_ALIGN)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        # --- width / max-width ---
        p.label(".do_width")
        p.mov(X0, X24); p.mov(X1, X25); p.bl("parse_css_len")
        p.cbz(X1, ".decl_loop")
        p.cmp_imm(X0, 40)              # ignore tiny percentage/0 widths
        p.blo(".decl_loop")
        p.str(W0, X21, RULE_OFF_WIDTH)
        p.ldr(W2, X21, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_WIDTH)
        p.str(W2, X21, RULE_OFF_MASK)
        p.b(".decl_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # css_parse_stylesheet(ptr=X0, len=X1)
    # Parses `<style>` blocks into BUF_CSS_RULES (handling comments, @media, comma selectors).
    # ==================================================================
    with p.func("css_parse_stylesheet"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26])
        p.mov(X19, X0)                 # cur
        p.add(X20, X0, X1)             # end

        p.label(".rule_loop")
        # Skip whitespace & comments
        p.label(".ws")
        p.cmp(X19, X20); p.bhs(".done")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" ")); p.bls(".ws_inc")
        p.cmp_imm(W0, ord("/")); p.bne(".chk_at")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".done")
        p.ldrb(W1, X19, 1); p.cmp_imm(W1, ord("*")); p.bne(".chk_at")
        p.add_imm(X19, X19, 2)
        p.label(".cmt")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".done")
        p.ldrb(W0, X19, 0); p.ldrb(W1, X19, 1); p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("*")); p.bne(".cmt")
        p.cmp_imm(W1, ord("/")); p.bne(".cmt")
        p.add_imm(X19, X19, 1); p.b(".ws")
        p.label(".ws_inc")
        p.add_imm(X19, X19, 1); p.b(".ws")

        # Skip @-rules (@media { ... } or @import ...;)
        p.label(".chk_at")
        p.cmp_imm(W0, ord("@")); p.bne(".read_sel")
        p.mov_imm(X1, 0)               # brace depth
        p.label(".at_skip")
        p.cmp(X19, X20); p.bhs(".done")
        p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, ord(";")); p.bne(".at_ob")
        p.cbz(X1, ".rule_loop")
        p.label(".at_ob")
        p.cmp_imm(W0, ord("{")); p.bne(".at_cb")
        p.add_imm(X1, X1, 1); p.b(".at_skip")
        p.label(".at_cb")
        p.cmp_imm(W0, ord("}")); p.bne(".at_skip")
        p.sub_imm(X1, X1, 1)
        p.cbz(X1, ".rule_loop")
        p.b(".at_skip")

        # Read selector list up to '{'
        p.label(".read_sel")
        p.mov(X21, X19)                # sel_list start
        p.label(".sel_scan")
        p.cmp(X19, X20); p.bhs(".done")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("{")); p.beq(".got_ob")
        p.add_imm(X19, X19, 1); p.b(".sel_scan")

        p.label(".got_ob")
        p.mov(X22, X19)                # sel_list end
        p.add_imm(X19, X19, 1)         # past '{'
        p.mov(X23, X19)                # decl_block start
        p.label(".blk_scan")
        p.cmp(X19, X20); p.bhs(".got_cb")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("}")); p.beq(".got_cb")
        p.add_imm(X19, X19, 1); p.b(".blk_scan")
        p.label(".got_cb")
        p.sub(X24, X19, X23)           # X24 = decl_block len
        p.cmp(X19, X20); p.bhs(".emit_sels")
        p.add_imm(X19, X19, 1)         # past '}'

        # Split selector list [X21..X22) by ',' and emit one CSS rule per selector
        p.label(".emit_sels")
        p.mov(X25, X21)
        p.label(".comma_loop")
        p.cmp(X25, X22); p.bhs(".rule_loop")
        # Trim leading spaces
        p.label(".sl_ltrim")
        p.cmp(X25, X22); p.bhs(".rule_loop")
        p.ldrb(W0, X25, 0)
        p.cmp_imm(W0, ord(" ")); p.bhi(".sl_find")
        p.add_imm(X25, X25, 1); p.b(".sl_ltrim")

        p.label(".sl_find")
        p.mov(X26, X25)                # single sel start
        p.label(".sl_end")
        p.cmp(X25, X22); p.bhs(".sl_got")
        p.ldrb(W0, X25, 0)
        p.cmp_imm(W0, ord(",")); p.beq(".sl_got")
        p.add_imm(X25, X25, 1); p.b(".sl_end")

        p.label(".sl_got")
        p.sub(X1, X25, X26)            # single sel len
        p.cmp(X25, X22); p.bhs(".sl_rtrim")
        p.add_imm(X25, X25, 1)         # advance past ','

        p.label(".sl_rtrim")
        p.cbz(X1, ".comma_loop")
        p.sub_imm(X2, X1, 1)
        p.ldrb_reg(W0, X26, X2)
        p.cmp_imm(W0, ord(" ")); p.bhi(".sl_alloc")
        p.sub_imm(X1, X1, 1); p.b(".sl_rtrim")

        # Allocate slot in BUF_CSS_RULES
        p.label(".sl_alloc")
        p.ldr(X2, STATE, ST_CSS_RULE_CNT)
        p.mov_imm(X3, CAP_CSS_RULES)
        p.cmp(X2, X3); p.bhs(".rule_loop")
        p.add_imm(X3, X2, 1)
        p.str(X3, STATE, ST_CSS_RULE_CNT)
        p.ldr(X3, STATE, ST_PTR_CSS_RULES)
        p.add(X3, X3, X2, "lsl", 7)    # rule ptr = base + idx * 128

        # Zero rule struct (128 bytes)
        p.mov(X4, X3)                  # save rule ptr in X4 (callee-clobbered? save on stack!)
        p.sub_imm(SP, SP, 32)
        p.str(X3, SP, 0)               # [SP+0] = rule ptr
        p.str(X1, SP, 8)               # [SP+8] = sel len
        p.mov(X0, X3); p.mov_imm(X1, 0); p.mov_imm(X2, RULE_SIZE); p.bl("memset")
        p.ldr(X3, SP, 0)
        p.ldr(X1, SP, 8)
        p.add_imm(SP, SP, 32)

        # Copy lowercased selector (stopping at ':' pseudo-class or space, max 46 chars)
        p.mov_imm(X4, 0)
        p.label(".sl_cpy")
        p.cmp(X4, X1); p.bhs(".sl_term")
        p.cmp_imm(X4, 46); p.bhs(".sl_term")
        p.ldrb_reg(W0, X26, X4)
        p.cmp_imm(W0, ord(":")); p.beq(".sl_term")  # strip :link/:visited/:hover!
        p.cmp_imm(W0, ord(" ")); p.beq(".sl_term")
        # lowercase ASCII
        p.sub_imm(W5, W0, ord("A"))
        p.cmp_imm(W5, 25); p.bhi(".sl_noc")
        p.add_imm(W0, W0, 32)
        p.label(".sl_noc")
        p.strb_reg(W0, X3, X4)
        p.add_imm(X4, X4, 1)
        p.b(".sl_cpy")
        p.label(".sl_term")
        p.strb_reg(WZR, X3, X4)

        # Parse declarations into rule struct X3
        p.mov(X0, X23)
        p.mov(X1, X24)
        p.mov(X2, X3)
        p.bl("css_apply_decl_block")
        p.b(".comma_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26])

    # ==================================================================
    # css_merge_rule(dst=X0, src=X1)
    # Compact bit-loop merging any properties set in src.mask into dst!
    # ==================================================================
    lbl_merge_offs = p.rodata(bytes([
        RULE_OFF_COLOR, RULE_OFF_BG, RULE_OFF_FSIZE, RULE_OFF_MAR_Y,
        RULE_OFF_MAR_X, RULE_OFF_PAD_Y, RULE_OFF_PAD_X, RULE_OFF_BDW,
        RULE_OFF_DISP, RULE_OFF_ALIGN, RULE_OFF_WIDTH, RULE_OFF_BOLD,
    ]), align=4)
    with p.func("css_merge_rule"):
        p.ldr(W2, X1, RULE_OFF_MASK)
        p.cbz(W2, ".done")
        p.ldr(W3, X0, RULE_OFF_MASK)
        p.orr(W3, W3, W2)
        p.str(W3, X0, RULE_OFF_MASK)
        p.adr(X5, lbl_merge_offs)
        p.mov_imm(X6, 0)
        p.label(".mloop")
        p.cmp_imm(X6, 12); p.bhs(".chk_bdcol")
        p.lsr(W7, W2, W6)
        p.tbz(W7, 0, ".mnext")
        p.ldrb_reg(W8, X5, X6)
        p.ldr_reg(W4, X1, X8)
        p.str_reg(W4, X0, X8)
        p.label(".mnext")
        p.add_imm(X6, X6, 1); p.b(".mloop")
        p.label(".chk_bdcol")
        p.tst_imm(W2, CSS_M_BD); p.beq(".done")
        p.ldr(W4, X1, RULE_OFF_BDCOL); p.str(W4, X0, RULE_OFF_BDCOL)
        p.label(".done")
        p.ret()

    # ==================================================================
    # css_match_element(tag=X0, class_str=X1, id_str=X2, out_props=X3)
    # Matches tag, .class (any space-separated class), and #id rules in BUF_CSS_RULES.
    # ==================================================================
    with p.func("css_match_element"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0)                 # tag
        p.mov(X20, X1)                 # class_str
        p.mov(X21, X2)                 # id_str
        p.mov(X22, X3)                 # out_props

        # Zero out_props
        p.mov(X0, X22); p.mov_imm(X1, 0); p.mov_imm(X2, RULE_SIZE); p.bl("memset")

        p.ldr(X23, STATE, ST_PTR_CSS_RULES)
        p.ldr(X24, STATE, ST_CSS_RULE_CNT)
        p.mov_imm(X25, 0)

        p.label(".loop")
        p.cmp(X25, X24); p.bhs(".done")
        p.add(X9, X23, X25, "lsl", 7)  # X9 = rule ptr
        p.ldrb(W0, X9, 0)
        p.cbz(W0, ".next")

        # Check selector prefix: '.' (class), '#' (id), or tag name
        p.cmp_imm(W0, ord("."))
        p.beq(".try_class")
        p.cmp_imm(W0, ord("#"))
        p.beq(".try_id")

        # Tag match
        p.mov(X0, X9)
        p.mov(X1, X19)
        p.bl("strcmp")
        p.cbnz(X0, ".next")
        p.b(".apply")

        # #id match
        p.label(".try_id")
        p.ldrb(W0, X21, 0)
        p.cbz(W0, ".next")
        p.add_imm(X0, X9, 1)
        p.mov(X1, X21)
        p.bl("strcmp")
        p.cbnz(X0, ".next")
        p.b(".apply")

        # .class match (check space-separated tokens in X20!)
        p.label(".try_class")
        p.ldrb(W0, X20, 0)
        p.cbz(W0, ".next")
        p.add_imm(X0, X9, 1)
        p.bl("strlen")
        p.mov(X10, X0)                 # target class len
        p.mov(X11, X20)                # scan ptr in class_str
        p.label(".cls_tok")
        p.ldrb(W0, X11, 0)
        p.cbz(W0, ".next")
        p.cmp_imm(W0, ord(" ")); p.bhi(".cls_meas")
        p.add_imm(X11, X11, 1); p.b(".cls_tok")
        p.label(".cls_meas")
        p.mov(X12, X11)                # tok start
        p.label(".cls_end")
        p.ldrb(W0, X11, 0)
        p.cbz(W0, ".cls_cmp")
        p.cmp_imm(W0, ord(" ")); p.bls(".cls_cmp")
        p.add_imm(X11, X11, 1); p.b(".cls_end")
        p.label(".cls_cmp")
        p.sub(X13, X11, X12)           # tok len
        p.cmp(X13, X10); p.bne(".cls_tok")
        p.mov(X0, X12)
        p.add(X9, X23, X25, "lsl", 7)
        p.add_imm(X1, X9, 1)
        p.mov(X2, X10)
        p.bl("memcasecmp")
        p.cbnz(X0, ".cls_tok")

        p.label(".apply")
        p.add(X1, X23, X25, "lsl", 7)
        p.mov(X0, X22)
        p.bl("css_merge_rule")

        p.label(".next")
        p.add_imm(X25, X25, 1)
        p.b(".loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # decode_entity(ptr=X0, end=X1) -> X0: decoded ASCII char (0 if none), X1: bytes consumed
    # `ptr` points AT '&'.
    # ==================================================================
    with p.func("decode_entity"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)                 # points at '&'
        p.mov(X20, X1)                 # end
        p.add_imm(X21, X19, 1)         # after '&'
        # Find ';' within 10 bytes
        p.mov(X22, X21)
        p.mov_imm(X2, 0)
        p.label(".find_sc")
        p.cmp(X22, X20); p.bhs(".literal_amp")
        p.cmp_imm(X2, 10); p.bhs(".literal_amp")
        p.ldrb(W0, X22, 0)
        p.cmp_imm(W0, ord(";")); p.beq(".got_sc")
        p.add_imm(X22, X22, 1)
        p.add_imm(X2, X2, 1)
        p.b(".find_sc")

        p.label(".got_sc")
        p.sub(X22, X22, X21)           # X22 = entity name len
        p.cbz(X22, ".literal_amp")

        # Numeric entity &#... or &#x...
        p.ldrb(W0, X21, 0)
        p.cmp_imm(W0, ord("#")); p.bne(".named")
        p.cmp_imm(X22, 2); p.blo(".literal_amp")
        p.ldrb(W0, X21, 1)
        p.orr_imm(W0, W0, 0x20)
        p.cmp_imm(W0, ord("x")); p.bne(".dec_num")
        p.add_imm(X0, X21, 2)
        p.sub_imm(X1, X22, 2)
        p.bl("parse_hex_u64")
        p.b(".num_clamp")
        p.label(".dec_num")
        p.add_imm(X0, X21, 1)
        p.sub_imm(X1, X22, 1)
        p.bl("atoi_u64")
        p.label(".num_clamp")
        # Map common Unicode punctuation cleanly to printable ASCII!
        p.cmp_imm(X0, 0xA0); p.bne(".nc1")
        p.mov_imm(X0, ord(" ")); p.b(".ok_ent")
        p.label(".nc1")
        p.sub_imm(X1, X0, 0x2000)      # single shifted imm12!
        p.cmp_imm(X1, 0x13); p.blo(".nc2")
        p.cmp_imm(X1, 0x15); p.bhi(".nc2")
        p.mov_imm(X0, ord("-")); p.b(".ok_ent")
        p.label(".nc2")
        p.cmp_imm(X1, 0x18); p.blo(".nc3")
        p.cmp_imm(X1, 0x1B); p.bhi(".nc3")
        p.mov_imm(X0, ord("'")); p.b(".ok_ent")
        p.label(".nc3")
        p.cmp_imm(X1, 0x1C); p.blo(".nc4")
        p.cmp_imm(X1, 0x1F); p.bhi(".nc4")
        p.mov_imm(X0, ord('"')); p.b(".ok_ent")
        p.label(".nc4")
        p.cmp_imm(X1, 0x22); p.bne(".nc5")
        p.mov_imm(X0, ord("*")); p.b(".ok_ent")
        p.label(".nc5")
        p.cmp_imm(X0, 32); p.blo(".sp_fallback")
        p.cmp_imm(X0, 126); p.bls(".ok_ent")
        p.label(".sp_fallback")
        p.mov_imm(X0, ord(" "))
        p.b(".ok_ent")

        p.label(".named")
        p.adr(X9, lbl_ent_tbl)
        p.label(".ne_loop")
        p.ldrb(W10, X9, 0); p.cbz(W10, ".literal_amp")
        p.cmp(X22, X10); p.bne(".ne_next")
        p.mov(X0, X21); p.add_imm(X1, X9, 2); p.mov(X2, X10)
        p.bl("memcasecmp")
        p.cbnz(X0, ".ne_next")
        p.ldrb(W0, X9, 1); p.b(".ok_ent")
        p.label(".ne_next")
        p.add_imm(X9, X9, 8); p.b(".ne_loop")

        p.label(".literal_amp")
        p.mov_imm(X0, ord("&"))
        p.mov_imm(X1, 1)
        p.b(".done")

        p.label(".ok_ent")
        p.add_imm(X1, X22, 2)          # '&' + name + ';'
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # emit_draw_cmd(type=W0, x=W1, y=W2, w=W3, h=W4, fg=W5, bg=W6) -> X0: cmd index or -1
    # Initializes a 64-byte command slot in BUF_DRAW_CMDS.
    # ==================================================================
    with p.func("emit_draw_cmd"):
        p.ldr(X9, STATE, ST_DRAW_CNT)
        p.mov_imm(X10, CAP_DRAW_CMDS)
        p.cmp(X9, X10)
        p.bhs(".full")
        p.add_imm(X11, X9, 1)
        p.str(X11, STATE, ST_DRAW_CNT)
        p.ldr(X12, STATE, ST_PTR_DRAW_CMDS)
        p.add(X12, X12, X9, "lsl", 6)  # * 64
        p.str(W0, X12, CMD_OFF_TYPE)
        p.str(WZR, X12, CMD_OFF_FLAGS)
        p.str(W1, X12, CMD_OFF_X)
        p.str(W2, X12, CMD_OFF_Y)
        p.str(W3, X12, CMD_OFF_W)
        p.str(W4, X12, CMD_OFF_H)
        p.str(W5, X12, CMD_OFF_FG)
        p.str(W6, X12, CMD_OFF_BG)
        p.str(XZR, X12, CMD_OFF_PTR)
        p.str(WZR, X12, CMD_OFF_LEN)
        p.mov_imm(W13, 8)
        p.str(W13, X12, CMD_OFF_CHARW)
        p.mov_imm(W13, -1)
        p.str(W13, X12, CMD_OFF_LINKIDX)
        p.str(WZR, X12, CMD_OFF_EXTRA)
        p.mov(X0, X9)
        p.ret()
        p.label(".full")
        p.mov_imm(X0, -1)
        p.ret()

    # ==================================================================
    # _lay_top_frame() -> X0: pointer to current top StyleFrame on LAY_STACK_BASE
    # ==================================================================
    with p.func("_lay_top_frame"):
        p.ldr(X1, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X2, LAY_VARS)
        p.add(X2, X1, X2)
        p.ldr(X3, X2, LV_DEPTH)
        p.mov_imm(X4, SF_SIZE)
        p.mul(X3, X3, X4)
        p.mov_imm(X4, LAY_STACK_BASE)
        p.add(X0, X1, X4)
        p.add(X0, X0, X3)
        p.ret()

    # ==================================================================
    # _lay_newline(extra_y=X0)
    # Ends current line, advances LV_CUR_Y by max(LV_LINE_H, top.charw*2) + extra_y,
    # resets LV_CUR_X = top.left_x, invalidates line merging.
    # ==================================================================
    with p.func("_lay_newline"):
        p.prologue([X19])
        p.mov(X19, X0)
        p.bl("_lay_top_frame")
        p.mov(X9, X0)                  # top frame
        p.ldr(X10, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X11, LAY_VARS)
        p.add(X10, X10, X11)           # X10 = LV

        p.ldr(X1, X10, LV_AT_LINE_START)
        p.cbnz(X1, ".only_extra")

        p.ldr(X2, X10, LV_LINE_H)
        p.ldr(W3, X9, SF_CHARW)
        p.lsl_imm(X3, X3, 1)           # char_h = char_w * 2
        p.add_imm(X3, X3, 4)           # +4px line leading
        p.cmp(X2, X3)
        p.csel(X2, X2, X3, "gt")
        p.ldr(X4, X10, LV_CUR_Y)
        p.add(X4, X4, X2)
        p.str(X4, X10, LV_CUR_Y)
        p.str(XZR, X10, LV_LINE_H)

        p.label(".only_extra")
        p.cbz(X19, ".reset_x")
        p.ldr(X4, X10, LV_CUR_Y)
        p.add(X4, X4, X19)
        p.str(X4, X10, LV_CUR_Y)

        p.label(".reset_x")
        p.ldrsw(X5, X9, SF_LEFT_X)
        p.str(X5, X10, LV_CUR_X)
        p.mov_imm(X5, 1)
        p.str(X5, X10, LV_AT_LINE_START)
        p.str(XZR, X10, LV_NEED_SPACE)
        p.mov_imm(X5, -1)
        p.str(X5, X10, LV_LINE_CMD_IDX)
        p.epilogue([X19])

    # ==================================================================
    # _lay_emit_word(ptr=X0, len=X1, force_space=X2)
    # Word-wraps and appends a decoded word into BUF_TEXT_POOL + BUF_DRAW_CMDS (+ BUF_LINKS).
    # Merges contiguous words on the same line with identical style into ONE draw cmd!
    # ==================================================================
    with p.func("_lay_emit_word"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27])
        p.mov(X19, X0)                 # word ptr
        p.mov(X20, X1)                 # word len
        p.mov(X21, X2)                 # prepend space? (0 or 1)
        p.cbz(X20, ".done")

        p.bl("_lay_top_frame")
        p.mov(X22, X0)                 # X22 = top frame
        p.ldr(X23, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_VARS)
        p.add(X23, X23, X9)            # X23 = LV

        p.ldr(W24, X22, SF_CHARW)      # X24 = char_w (8,10,12,16)
        p.lsl_imm(X25, X24, 1)         # X25 = char_h (16,20,24,32)

        # Suppress leading space at line start
        p.ldr(X9, X23, LV_AT_LINE_START)
        p.cbz(X9, ".calc_w")
        p.mov_imm(X21, 0)

        p.label(".calc_w")
        # Pixel width needed = (word_len + prepend_space) * char_w
        p.add(X26, X20, X21)
        p.mul(X26, X26, X24)           # X26 = needed px width

        p.ldr(X9, X23, LV_CUR_X)
        p.ldrsw(X10, X22, SF_RIGHT_X)
        p.add(X11, X9, X26)
        p.cmp(X11, X10)
        p.ble(".fits_line")

        # Wrap to next line if not already at line start
        p.ldr(X12, X23, LV_AT_LINE_START)
        p.cbnz(X12, ".fits_line")
        p.mov_imm(X0, 0)
        p.bl("_lay_newline")
        p.mov_imm(X21, 0)
        p.mul(X26, X20, X24)

        p.label(".fits_line")
        # Check text pool capacity
        p.ldr(X9, STATE, ST_TEXT_POOL_POS)
        p.add(X10, X9, X20)
        p.add(X10, X10, X21)
        p.mov_imm(X11, CAP_TEXT_POOL)
        p.cmp(X10, X11)
        p.bhs(".done")

        # Can we merge with LV_LINE_CMD_IDX?
        # Merge ONLY if: cmd_idx >= 0, same fg/flags/charw/link_active==0 (or same link),
        # AND text pool end == cmd.ptr + cmd.len!
        p.ldr(X27, X23, LV_LINE_CMD_IDX)
        p.cmp_imm(X27, 0)
        p.blt(".new_cmd")
        p.ldr(W0, X22, SF_COLOR)
        p.ldr(X1, X23, LV_LINE_FG)
        p.cmp(X0, X1); p.bne(".new_cmd")
        p.ldr(W0, X22, SF_FLAGS)
        p.ldr(X1, X23, LV_LINE_FLAGS)
        p.cmp(X0, X1); p.bne(".new_cmd")
        p.ldr(X1, X23, LV_LINE_CHARW)
        p.cmp(X24, X1); p.bne(".new_cmd")
        # Check link match: if active link, keep merging into same link cmd & expand its link rect!
        p.ldr(W0, X22, SF_LINK_ACTIVE)
        p.ldr(X1, X23, LV_LINE_LINK)
        p.cbz(W0, ".chk_nolink")
        p.cmp_imm(X1, 0); p.blt(".new_cmd")
        p.b(".do_merge")
        p.label(".chk_nolink")
        p.cmp_imm(X1, 0); p.bge(".new_cmd")

        p.label(".do_merge")
        # Append [optional space + word] directly to BUF_TEXT_POOL at ST_TEXT_POOL_POS
        p.ldr(X10, STATE, ST_PTR_TEXT_POOL)
        p.ldr(X11, STATE, ST_TEXT_POOL_POS)
        p.add(X10, X10, X11)
        p.cbz(X21, ".m_cpy")
        p.mov_imm(W0, ord(" "))
        p.strb_post(W0, X10, 1)
        p.add_imm(X11, X11, 1)
        p.label(".m_cpy")
        p.mov(X0, X10); p.mov(X1, X19); p.mov(X2, X20); p.bl("memcpy")
        p.add(X11, X11, X20)
        p.str(X11, STATE, ST_TEXT_POOL_POS)

        # Update DRAW_CMDS[X27].len and .w
        p.ldr(X12, STATE, ST_PTR_DRAW_CMDS)
        p.add(X12, X12, X27, "lsl", 6)
        p.ldr(W0, X12, CMD_OFF_LEN)
        p.add(W0, W0, W20)
        p.add(W0, W0, W21)
        p.str(W0, X12, CMD_OFF_LEN)
        p.ldr(W1, X12, CMD_OFF_W)
        p.add(W1, W1, W26)
        p.str(W1, X12, CMD_OFF_W)

        # Also expand link hit rect width if inside a link
        p.ldr(X13, X23, LV_LINE_LINK)
        p.cmp_imm(X13, 0); p.blt(".adv_cursor")
        p.ldr(X14, STATE, ST_PTR_LINKS)
        p.add(X14, X14, X13, "lsl", 8) # * 256
        p.str(W1, X14, LINK_OFF_W)
        p.b(".adv_cursor")

        # --- Emit a brand new TEXT draw command ---
        p.label(".new_cmd")
        # If prepend_space requested on a new style span, advance cur_x by char_w
        # so leading space isn't underlined as part of a link/code span!
        p.cbz(X21, ".nc_nosp")
        p.ldr(X9, X23, LV_CUR_X)
        p.add(X9, X9, X24)
        p.str(X9, X23, LV_CUR_X)
        p.sub(X26, X26, X24)           # remaining span width is word_len * char_w
        p.mov_imm(X21, 0)
        p.label(".nc_nosp")
        p.ldr(X10, STATE, ST_PTR_TEXT_POOL)
        p.ldr(X11, STATE, ST_TEXT_POOL_POS)
        p.add(X12, X10, X11)           # X12 = text start ptr in pool
        p.mov(X13, X12)
        p.label(".n_cpy")
        p.mov(X0, X13); p.mov(X1, X19); p.mov(X2, X20)
        # Save X12 across memcpy in X27
        p.mov(X27, X12)
        p.bl("memcpy")
        p.ldr(X11, STATE, ST_TEXT_POOL_POS)
        p.add(X11, X11, X20)
        p.add(X11, X11, X21)
        p.str(X11, STATE, ST_TEXT_POOL_POS)

        # Check if inside active <a> link -> allocate BUF_LINKS entry!
        p.mov_imm(X14, -1)             # link_idx = -1
        p.ldr(W0, X22, SF_LINK_ACTIVE)
        p.cbz(W0, ".emit_tcmd")
        p.ldr(X15, STATE, ST_LINK_CNT)
        p.mov_imm(X0, CAP_LINKS)
        p.cmp(X15, X0); p.bhs(".emit_tcmd")
        p.mov(X14, X15)
        p.add_imm(X0, X15, 1)
        p.str(X0, STATE, ST_LINK_CNT)
        p.ldr(X0, STATE, ST_PTR_LINKS)
        p.add(X0, X0, X14, "lsl", 8)   # link entry ptr
        p.ldr(X1, X23, LV_CUR_X);  p.str(W1, X0, LINK_OFF_X)
        p.ldr(X1, X23, LV_CUR_Y);  p.str(W1, X0, LINK_OFF_Y)
        p.str(W26, X0, LINK_OFF_W)
        p.str(W25, X0, LINK_OFF_H)
        # Copy active href (max 238 chars)
        p.add_imm(X0, X0, LINK_OFF_HREF)
        p.ldr(X1, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X2, LAY_ACTIVE_HREF)
        p.add(X1, X1, X2)
        p.mov_imm(X2, 238)
        p.sub_imm(SP, SP, 16); p.str(X14, SP, 0)
        p.bl("memcpy")
        p.ldr(X14, SP, 0); p.add_imm(SP, SP, 16)
        p.ldr(X0, STATE, ST_PTR_LINKS)
        p.add(X0, X0, X14, "lsl", 8)
        p.strb(WZR, X0, LINK_OFF_HREF + 238)

        p.label(".emit_tcmd")
        p.sub_imm(SP, SP, 16); p.str(X14, SP, 0)
        p.mov_imm(W0, CMD_TEXT)
        p.ldr(X1, X23, LV_CUR_X)       # x
        p.ldr(X2, X23, LV_CUR_Y)       # y
        p.mov(W3, W26)                 # w
        p.mov(W4, W25)                 # h
        p.ldr(W5, X22, SF_COLOR)       # fg
        p.mov_imm(W6, COLOR_NONE)      # bg (inline bg if code/mark!)
        p.ldr(W7, X22, SF_FLAGS)
        p.tst_imm(W7, FLG_CODE)
        p.beq(".t_nobg")
        p.ldr(X8, X23, LV_IS_LIGHT_PG)
        p.mov_imm(W6, 0x1E293B)
        p.mov_imm(W9, 0xE2E8F0)
        p.cmp_imm(X8, 0)
        p.csel(W6, W9, W6, "ne")
        p.label(".t_nobg")
        p.bl("emit_draw_cmd")
        p.ldr(X14, SP, 0); p.add_imm(SP, SP, 16)
        p.cmp_imm(X0, 0); p.blt(".done")

        # Fill extended TEXT fields
        p.ldr(X12, STATE, ST_PTR_DRAW_CMDS)
        p.add(X12, X12, X0, "lsl", 6)
        p.ldr(W1, X22, SF_FLAGS);      p.str(W1, X12, CMD_OFF_FLAGS)
        p.str(X27, X12, CMD_OFF_PTR)
        p.add(W2, W20, W21);           p.str(W2, X12, CMD_OFF_LEN)
        p.str(W24, X12, CMD_OFF_CHARW)
        p.str(W14, X12, CMD_OFF_LINKIDX)

        # Save merge state
        p.str(X0, X23, LV_LINE_CMD_IDX)
        p.ldr(W1, X22, SF_COLOR);      p.str(X1, X23, LV_LINE_FG)
        p.ldr(W1, X22, SF_FLAGS);      p.str(X1, X23, LV_LINE_FLAGS)
        p.str(X24, X23, LV_LINE_CHARW)
        p.str(X14, X23, LV_LINE_LINK)

        p.label(".adv_cursor")
        p.ldr(X9, X23, LV_CUR_X)
        p.add(X9, X9, X26)
        p.str(X9, X23, LV_CUR_X)
        p.str(XZR, X23, LV_AT_LINE_START)
        # Update LV_LINE_H = max(LV_LINE_H, char_h + 4)
        p.add_imm(X10, X25, 4)
        p.ldr(X11, X23, LV_LINE_H)
        p.cmp(X10, X11)
        p.csel(X11, X10, X11, "gt")
        p.str(X11, X23, LV_LINE_H)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27])

    # ==================================================================
    # _lay_process_text(ptr=X0, end=X1)
    # Decodes entities & UTF-8 -> ASCII, feeds title/words/preformatted lines into layout.
    # ==================================================================
    with p.func("_lay_process_text"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0)                 # cur
        p.mov(X20, X1)                 # end

        p.ldr(X21, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_VARS)
        p.add(X21, X21, X9)            # X21 = LV

        # If inside <title>, capture text into BUF_TITLE!
        p.ldr(X0, X21, LV_IN_TITLE)
        p.cbz(X0, ".chk_hidden")
        p.ldr(X22, STATE, ST_PTR_TITLE)
        p.ldr(X23, STATE, ST_TITLE_LEN)
        p.label(".tloop")
        p.cmp(X19, X20); p.bhs(".tdone")
        p.cmp_imm(X23, 240); p.bhs(".tdone")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("&")); p.bne(".t_raw")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("decode_entity")
        p.add(X19, X19, X1); p.b(".t_store")
        p.label(".t_raw")
        p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, 32); p.bhs(".t_chkhi")
        p.mov_imm(W0, ord(" ")); p.b(".t_store")
        p.label(".t_chkhi")
        p.cmp_imm(W0, 126); p.bhi(".tloop")
        p.label(".t_store")
        p.strb_reg(W0, X22, X23)
        p.add_imm(X23, X23, 1)
        p.b(".tloop")
        p.label(".tdone")
        p.strb_reg(WZR, X22, X23)
        p.str(X23, STATE, ST_TITLE_LEN)
        p.b(".done")

        # Skip text if inside hidden subtree (<script>, <style>, <head>, display:none)
        p.label(".chk_hidden")
        p.ldr(X0, X21, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".done")
        p.ldr(X0, X21, LV_IN_STYLE)
        p.cbnz(X0, ".done")

        p.bl("_lay_top_frame")
        p.mov(X22, X0)                 # X22 = top frame
        p.ldr(X23, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_WORD_BUF)
        p.add(X23, X23, X9)            # X23 = LAY_WORD_BUF
        p.mov_imm(X24, 0)              # word len

        # Check PRE mode (preserves whitespace & newlines!)
        p.ldr(W0, X22, SF_FLAGS)
        p.tst_imm(W0, FLG_PRE)
        p.beq(".normal_loop")

        # --- PREFORMATTED MODE ---
        p.label(".pre_loop")
        p.cmp(X19, X20); p.bhs(".pre_flush_done")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("\r")); p.bne(".pre_nl")
        p.add_imm(X19, X19, 1); p.b(".pre_loop")
        p.label(".pre_nl")
        p.cmp_imm(W0, ord("\n")); p.bne(".pre_ch")
        p.add_imm(X19, X19, 1)
        p.cbz(X24, ".pre_do_nl")
        p.mov(X0, X23); p.mov(X1, X24); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.mov_imm(X24, 0)
        p.label(".pre_do_nl")
        # Force blank line advance even if line was empty
        p.str(XZR, X21, LV_AT_LINE_START)
        p.mov_imm(X0, 0); p.bl("_lay_newline")
        p.b(".pre_loop")
        p.label(".pre_ch")
        p.cmp_imm(W0, ord("&")); p.bne(".pre_raw")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("decode_entity")
        p.add(X19, X19, X1); p.b(".pre_put")
        p.label(".pre_raw")
        p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("\t")); p.bne(".pre_ascii")
        p.mov_imm(W0, ord(" "))
        p.label(".pre_ascii")
        p.cmp_imm(W0, 32); p.blo(".pre_loop")
        p.cmp_imm(W0, 126); p.bhi(".pre_loop")
        p.label(".pre_put")
        p.cmp_imm(X24, 145); p.blo(".pre_st")
        p.mov(W25, W0)
        p.mov(X0, X23); p.mov(X1, X24); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.str(XZR, X21, LV_AT_LINE_START)
        p.mov_imm(X0, 0); p.bl("_lay_newline")
        p.mov_imm(X24, 0)
        p.mov(W0, W25)
        p.label(".pre_st")
        p.strb_reg(W0, X23, X24)
        p.add_imm(X24, X24, 1)
        p.b(".pre_loop")
        p.label(".pre_flush_done")
        p.cbz(X24, ".done")
        p.mov(X0, X23); p.mov(X1, X24); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.b(".done")

        # --- NORMAL WORD-WRAPPED MODE ---
        p.label(".normal_loop")
        p.cmp(X19, X20); p.bhs(".norm_end")
        p.ldrb(W0, X19, 0)
        # Whitespace?
        p.cmp_imm(W0, ord(" ")); p.bhi(".not_ws")
        p.add_imm(X19, X19, 1)
        p.cbz(X24, ".mark_sp")
        p.mov(X0, X23); p.mov(X1, X24); p.ldr(X2, X21, LV_NEED_SPACE)
        p.bl("_lay_emit_word")
        p.mov_imm(X24, 0)
        p.label(".mark_sp")
        p.mov_imm(X0, 1)
        p.str(X0, X21, LV_NEED_SPACE)
        p.b(".normal_loop")

        p.label(".not_ws")
        p.cmp_imm(W0, ord("&")); p.bne(".try_utf8")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("decode_entity")
        p.add(X19, X19, X1)
        # If entity decoded to space (like &nbsp;), emit word or space
        p.cmp_imm(W0, ord(" ")); p.bne(".put_ch")
        p.cbz(X24, ".mark_sp")
        p.mov(X0, X23); p.mov(X1, X24); p.ldr(X2, X21, LV_NEED_SPACE)
        p.bl("_lay_emit_word")
        p.mov_imm(X24, 0)
        p.b(".mark_sp")

        p.label(".try_utf8")
        p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, 127); p.blo(".put_ch")
        # Map common UTF-8 sequences cleanly (E2 80 xx -> dashes/quotes/bullets, C2 A0 -> space)
        p.cmp_imm(W0, 0xC2); p.bne(".u_e2")
        p.cmp(X19, X20); p.bhs(".normal_loop")
        p.ldrb_post(W1, X19, 1)
        p.cmp_imm(W1, 0xA0); p.bne(".u_c2_b")
        p.b(".mark_sp")
        p.label(".u_c2_b")
        p.cmp_imm(W1, 0xB7); p.bne(".normal_loop")
        p.mov_imm(W0, ord("*")); p.b(".put_ch")
        p.label(".u_e2")
        p.cmp_imm(W0, 0xE2); p.bne(".normal_loop")
        p.add_imm(X1, X19, 1); p.cmp(X1, X20); p.bhs(".normal_loop")
        p.ldrb(W1, X19, 0); p.ldrb(W2, X19, 1)
        p.add_imm(X19, X19, 2)
        p.cmp_imm(W1, 0x80); p.bne(".normal_loop")
        p.cmp_imm(W2, 0x93); p.blo(".u_q")
        p.cmp_imm(W2, 0x95); p.bhi(".u_q")
        p.mov_imm(W0, ord("-")); p.b(".put_ch")
        p.label(".u_q")
        p.cmp_imm(W2, 0x98); p.blo(".u_dq")
        p.cmp_imm(W2, 0x9B); p.bhi(".u_dq")
        p.mov_imm(W0, ord("'")); p.b(".put_ch")
        p.label(".u_dq")
        p.cmp_imm(W2, 0x9C); p.blo(".u_bul")
        p.cmp_imm(W2, 0x9F); p.bhi(".u_bul")
        p.mov_imm(W0, ord('"')); p.b(".put_ch")
        p.label(".u_bul")
        p.cmp_imm(W2, 0xA2); p.bne(".normal_loop")
        p.mov_imm(W0, ord("*"))

        p.label(".put_ch")
        p.cmp_imm(X24, 60); p.blo(".p_store")
        # Break ultra-long unspaced tokens (like URLs) at 60 chars so they wrap cleanly
        p.mov(X0, X23); p.mov(X1, X24); p.ldr(X2, X21, LV_NEED_SPACE)
        p.bl("_lay_emit_word")
        p.str(XZR, X21, LV_NEED_SPACE)
        p.mov_imm(X24, 0)
        p.label(".p_store")
        p.strb_reg(W0, X23, X24)
        p.add_imm(X24, X24, 1)
        p.b(".normal_loop")

        p.label(".norm_end")
        p.cbz(X24, ".done")
        p.mov(X0, X23); p.mov(X1, X24); p.ldr(X2, X21, LV_NEED_SPACE)
        p.bl("_lay_emit_word")
        p.str(XZR, X21, LV_NEED_SPACE)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # _lay_handle_open_tag(tag_ptr=X0, attr_ptr=X1, attr_end=X2, self_closing=X3)
    # Parses attributes (href, style, class, id, bgcolor, alt, src), matches CSS rules,
    # pushes style frame, emits box bg/border/hr/bullets!
    # ==================================================================
    with p.func("_lay_handle_open_tag"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)
        p.mov(X19, X0)                 # tag name (already lowercase NUL-term in LAY_TAG_BUF)
        p.mov(X20, X1)                 # attr cur
        p.mov(X21, X2)                 # attr end
        p.mov(X22, X3)                 # self_closing flag

        p.ldr(X23, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_VARS)
        p.add(X24, X23, X9)            # X24 = LV

        # Clear per-tag attribute scratch buffers (first byte = 0)
        for off in (
            LAY_ID_BUF, LAY_CLASS_BUF, LAY_STYLE_BUF, LAY_HREF_BUF,
            LAY_BGATTR_BUF, LAY_ALT_BUF, LAY_SRC_BUF,
            LAY_NAME_BUF, LAY_TYPE_BUF, LAY_VAL_BUF, LAY_PH_BUF, LAY_ACT_ATTR, LAY_METHOD_BUF,
        ):
            p.mov_imm(X9, off)
            p.strb_reg(WZR, X23, X9)
        p.str(XZR, X24, LV_SRC_PTR)
        p.str(XZR, X24, LV_SRC_LEN)

        # ---- Parse attributes inside tag [X20..X21) ----
        p.label(".attr_loop")
        p.cmp(X20, X21); p.bhs(".attrs_done")
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(" ")); p.bls(".a_skip")
        p.cmp_imm(W0, ord("/")); p.bne(".a_name")
        p.label(".a_skip")
        p.add_imm(X20, X20, 1); p.b(".attr_loop")

        p.label(".a_name")
        p.mov(X25, X20)                # attr name start
        p.label(".an_loop")
        p.cmp(X20, X21); p.bhs(".attrs_done")
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord("=")); p.beq(".a_got_eq")
        p.cmp_imm(W0, ord(" ")); p.bls(".a_no_val")
        p.cmp_imm(W0, ord("/")); p.beq(".a_no_val")
        p.add_imm(X20, X20, 1); p.b(".an_loop")

        p.label(".a_no_val")
        # Boolean attr without '=val' (or spaces before '=')
        p.sub(X26, X20, X25)           # attr name len
        p.label(".anv_sp")
        p.cmp(X20, X21); p.bhs(".attrs_done")
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(" ")); p.bhi(".anv_chk")
        p.add_imm(X20, X20, 1); p.b(".anv_sp")
        p.label(".anv_chk")
        p.cmp_imm(W0, ord("=")); p.bne(".attr_loop")
        p.b(".a_after_eq")

        p.label(".a_got_eq")
        p.sub(X26, X20, X25)           # attr name len
        p.label(".a_after_eq")
        p.add_imm(X20, X20, 1)         # skip '='
        p.label(".av_sp")
        p.cmp(X20, X21); p.bhs(".attrs_done")
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(" ")); p.bhi(".av_quote")
        p.add_imm(X20, X20, 1); p.b(".av_sp")

        p.label(".av_quote")
        p.mov_imm(W27, 0)              # quote char (0 = unquoted)
        p.cmp_imm(W0, ord('"')); p.beq(".av_qset")
        p.cmp_imm(W0, ord("'")); p.bne(".av_start")
        p.label(".av_qset")
        p.mov(W27, W0)
        p.add_imm(X20, X20, 1)
        p.label(".av_start")
        p.mov(X9, X20)                 # val start
        p.label(".av_end")
        p.cmp(X20, X21); p.bhs(".av_got")
        p.ldrb(W0, X20, 0)
        p.cbz(W27, ".av_unq")
        p.cmp(W0, W27); p.beq(".av_got_q")
        p.add_imm(X20, X20, 1); p.b(".av_end")
        p.label(".av_unq")
        p.cmp_imm(W0, ord(" ")); p.bls(".av_got")
        p.add_imm(X20, X20, 1); p.b(".av_end")
        p.label(".av_got_q")
        p.sub(X10, X20, X9)            # val len
        p.add_imm(X20, X20, 1)         # skip closing quote
        p.b(".av_dispatch")
        p.label(".av_got")
        p.sub(X10, X20, X9)

        p.label(".av_dispatch")
        # Save val_ptr=X9, val_len=X10 on stack across memcasecmp
        p.str(X9, SP, 0)
        p.str(X10, SP, 8)

        attr_targets = [
            (a_href,        4, LAY_HREF_BUF,   250),
            (a_style,       5, LAY_STYLE_BUF,  500),
            (a_class,       5, LAY_CLASS_BUF,  250),
            (a_id,          2, LAY_ID_BUF,      60),
            (a_bgcolor,     7, LAY_BGATTR_BUF,  60),
            (a_alt,         3, LAY_ALT_BUF,    120),
            (a_src,         3, LAY_SRC_BUF,    250),
            (a_action,      6, LAY_ACT_ATTR,    94),
            (a_name,        4, LAY_NAME_BUF,    22),
            (a_type,        4, LAY_TYPE_BUF,    20),
            (a_value,       5, LAY_VAL_BUF,     90),
            (a_placeholder, 11, LAY_PH_BUF,     60),
            (a_method,      6, LAY_METHOD_BUF,  14),
        ]
        for albl, alen, dst_off, max_len in attr_targets:
            nxt = p.fresh("na")
            p.cmp_imm(X26, alen); p.bne(nxt)
            p.mov(X0, X25); p.adr(X1, albl); p.mov_imm(X2, alen)
            p.bl("memcasecmp")
            p.cbnz(X0, nxt)
            if dst_off == LAY_SRC_BUF:
                p.ldr(X1, SP, 0); p.ldr(X2, SP, 8)
                p.str(X1, X24, LV_SRC_PTR); p.str(X2, X24, LV_SRC_LEN)
            p.mov_imm(X0, dst_off); p.mov_imm(X3, max_len); p.b(".attr_copy_dst")
            p.label(nxt)
        p.b(".attr_loop")

        # Shared attribute copy tail (X0=dst_off, X3=max_len, [SP+0]=val_ptr, [SP+8]=val_len)
        p.label(".attr_copy_dst")
        p.add(X0, X23, X0)
        p.ldr(X1, SP, 0); p.ldr(X2, SP, 8)
        p.cmp(X2, X3); p.csel(X2, X3, X2, "hi")
        p.str(X0, SP, 16); p.str(X2, SP, 24)
        p.bl("memcpy")
        p.ldr(X0, SP, 16); p.ldr(X2, SP, 24)
        p.strb_reg(WZR, X0, X2)
        p.b(".attr_loop")

        p.label(".attrs_done")

        # Helper to check tag name in X19
        def is_tag(tlbl: str, jump_to: str) -> None:
            p.mov(X0, X19); p.adr(X1, tlbl); p.bl("strcmp")
            p.cbz(X0, jump_to)

        # ---- Special tags: <title>, <style>, <script>, <br>, <hr>, <img>, <form>, <input>, void tags ----
        is_tag(t_title, ".tag_title")
        is_tag(t_style, ".tag_style")
        if has_js:
            is_tag(t_script, ".tag_script")
        is_tag(t_br,    ".tag_br")
        is_tag(t_hr,    ".tag_hr")
        is_tag(t_img,   ".tag_img")
        is_tag(t_form,  ".tag_form")
        is_tag(t_input, ".tag_input")

        # Skip void tags without pushing onto stack (table-driven!)
        p.mov(X0, X19); p.adr(X1, lbl_void_tags); p.bl("_in_tag_list")
        p.cbnz(X0, ".done")

        p.b(".push_element")

        p.label(".tag_title")
        # Only capture the document's first <title> (ignore later inline <svg><title> tags!)
        p.ldr(X0, STATE, ST_TITLE_LEN)
        p.cbnz(X0, ".done")
        p.mov_imm(X0, 1)
        p.str(X0, X24, LV_IN_TITLE)
        p.b(".done")

        p.label(".tag_style")
        p.mov_imm(X0, 1)
        p.str(X0, X24, LV_IN_STYLE)
        p.b(".done")

        if has_js:
            p.label(".tag_script")
            # Only execute inline <script> (no src= attribute and not inside hidden subtree)
            p.ldr(X0, X24, LV_HIDDEN_DEPTH)
            p.cmp_imm(X0, 0); p.bge(".push_element")
            p.mov_imm(X9, LAY_SRC_BUF); p.add(X0, X23, X9)
            p.ldrb(W1, X0, 0)
            p.cbnz(W1, ".push_element")
            p.mov_imm(X0, 1)
            p.str(X0, X24, LV_IN_SCRIPT)
            p.b(".done")

        p.label(".tag_br")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".done")
        p.str(XZR, X24, LV_AT_LINE_START)  # force line advance even if empty
        p.mov_imm(X0, 0); p.bl("_lay_newline")
        p.b(".done")

        p.label(".tag_hr")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".done")
        p.mov_imm(X0, 8); p.bl("_lay_newline")
        p.bl("_lay_top_frame")
        p.mov(X25, X0)
        p.mov_imm(W0, CMD_HR_LINE)
        p.ldrsw(X1, X25, SF_LEFT_X)
        p.ldr(X2, X24, LV_CUR_Y)
        p.ldrsw(X3, X25, SF_RIGHT_X)
        p.sub(X3, X3, X1)
        p.mov_imm(W4, 2)
        p.mov_imm(W5, 0x475569)        # slate hr color
        p.mov_imm(W6, COLOR_NONE)
        p.bl("emit_draw_cmd")
        p.mov_imm(X0, 12); p.bl("_lay_newline")
        p.b(".done")

        p.label(".tag_img")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".done")
        if has_img:
            # Try decoding real PNG/BMP inline image from full untruncated src="..."!
            p.ldr(X0, X24, LV_SRC_PTR)
            p.ldr(X1, X24, LV_SRC_LEN)
            p.cbz(X1, ".img_alt_fallback")
            p.bl("img_decode_src")     # X0=px_ptr, X1=w, X2=h
            p.cbz(X0, ".img_alt_fallback")
            p.mov(X25, X0); p.mov(X26, X1); p.mov(X27, X2)
            p.mov_imm(X0, 6); p.bl("_lay_newline")
            p.bl("_lay_top_frame")
            p.mov(X9, X0)
            p.mov_imm(W0, CMD_IMAGE)
            p.ldrsw(X1, X9, SF_LEFT_X)
            p.ldr(X2, X24, LV_CUR_Y)
            p.mov(W3, W26)
            p.mov(W4, W27)
            p.mov_imm(W5, 0)
            p.mov_imm(W6, COLOR_NONE)
            p.bl("emit_draw_cmd")
            p.cmp_imm(X0, 0); p.blt(".done")
            p.ldr(X1, STATE, ST_PTR_DRAW_CMDS)
            p.add(X1, X1, X0, "lsl", 6)
            p.str(X25, X1, CMD_OFF_PTR)
            p.str(W26, X1, CMD_OFF_LEN)
            p.str(W27, X1, CMD_OFF_EXTRA)
            p.ldr(X2, X24, LV_CUR_Y)
            p.add(X2, X2, X27)
            p.add_imm(X2, X2, 10)
            p.str(X2, X24, LV_CUR_Y)
            p.b(".done")
        p.label(".img_alt_fallback")
        # If alt text exists, render subtle [IMG: alt] badge
        p.mov_imm(X9, LAY_ALT_BUF)
        p.add(X25, X23, X9)
        p.ldrb(W0, X25, 0)
        p.cbz(W0, ".done")
        p.adr(X0, s_img_open); p.mov_imm(X1, 6); p.mov_imm(X2, 1); p.bl("_lay_emit_word")
        p.mov(X0, X25); p.bl("strlen")
        p.mov(X1, X0); p.mov(X0, X25); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.adr(X0, s_img_close); p.mov_imm(X1, 1); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.b(".done")

        # --- <form action="..." method="get|post">: capture action & method ---
        p.label(".tag_form")
        p.mov_imm(X9, LAY_FORM_ACTION); p.add(X0, X23, X9)
        p.mov_imm(X9, LAY_ACT_ATTR);    p.add(X1, X23, X9)
        p.bl("strcpy_end")
        p.mov_imm(X9, LAY_METHOD_BUF); p.add(X0, X23, X9)
        p.adr(X1, v_post); p.mov_imm(X2, 4); p.bl("strncasecmp")
        p.cmp_imm(X0, 0); p.cset(X0, "eq")
        p.str(X0, X24, LV_FORM_POST)
        p.b(".push_element")

        # --- <input type="text|search|submit">: render interactive widget + register hit rect! ---
        p.label(".tag_input")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".done")
        p.mov_imm(X9, LAY_TYPE_BUF); p.add(X25, X23, X9)
        for skip_t in (v_hidden, v_checkbox, v_radio):
            p.mov(X0, X25); p.adr(X1, skip_t); p.mov_imm(X2, 6); p.bl("strncasecmp")
            p.cbz(X0, ".done")
        # Determine submit vs text input -> X26 = is_submit (0 or 1)
        p.mov_imm(X26, 0)
        p.mov(X0, X25); p.adr(X1, v_submit); p.mov_imm(X2, 7); p.bl("strncasecmp")
        p.cbz(X0, ".inp_issub")
        p.mov(X0, X25); p.adr(X1, v_button); p.mov_imm(X2, 7); p.bl("strncasecmp")
        p.cbnz(X0, ".inp_place")
        p.label(".inp_issub")
        p.mov_imm(X26, 1)

        p.label(".inp_place")
        # Widget geometry: w=92 (submit) or 280 (text), h=30; wrap line if doesn't fit
        p.mov_imm(X25, 280); p.mov_imm(X0, 92); p.cmp_imm(X26, 0); p.csel(X25, X0, X25, "ne")
        p.bl("_lay_top_frame"); p.mov(X27, X0)
        p.ldr(X9, X24, LV_CUR_X); p.add(X10, X9, X25)
        p.ldrsw(X11, X27, SF_RIGHT_X)
        p.cmp(X10, X11); p.ble(".inp_draw")
        p.ldr(X0, X24, LV_AT_LINE_START); p.cbnz(X0, ".inp_draw")
        p.mov_imm(X0, 4); p.bl("_lay_newline")

        p.label(".inp_draw")
        p.ldr(X9, X24, LV_CUR_X); p.ldr(X10, X24, LV_CUR_Y)
        p.str(X9, SP, 0); p.str(X10, SP, 8)
        # Background rect
        p.mov_imm(W0, CMD_FILL_RECT); p.mov(W1, W9); p.mov(W2, W10); p.mov(W3, W25); p.mov_imm(W4, 30)
        p.mov_imm(W5, 0)
        p.mov_imm(W6, 0x000F172A); p.mov_imm(W7, 0x000284C7); p.cmp_imm(X26, 0); p.csel(W6, W7, W6, "ne")
        p.bl("emit_draw_cmd")
        # Border rect (1px solid)
        p.ldr(X9, SP, 0); p.ldr(X10, SP, 8)
        p.mov_imm(W0, CMD_BORDER_RECT); p.mov(W1, W9); p.mov(W2, W10); p.mov(W3, W25); p.mov_imm(W4, 30)
        p.mov_imm(W5, 0x00475569); p.mov_imm(W7, 0x0038BDF8); p.cmp_imm(X26, 0); p.csel(W5, W7, W5, "ne")
        p.mov_imm(W6, COLOR_NONE)
        p.bl("emit_draw_cmd")
        p.cmp_imm(X0, 0); p.blt(".inp_after_bd")
        p.ldr(X1, STATE, ST_PTR_DRAW_CMDS); p.add(X1, X1, X0, "lsl", 6)
        p.mov_imm(W2, 1); p.str(W2, X1, CMD_OFF_EXTRA)
        p.label(".inp_after_bd")
        # Label / placeholder text inside box
        p.mov_imm(X9, LAY_VAL_BUF); p.add(X1, X23, X9); p.ldrb(W0, X1, 0); p.cbnz(W0, ".inp_lbl")
        p.cbnz(X26, ".inp_def_s")
        p.mov_imm(X9, LAY_PH_BUF); p.add(X1, X23, X9); p.ldrb(W0, X1, 0); p.cbnz(W0, ".inp_lbl")
        p.b(".inp_reg")
        p.label(".inp_def_s")
        p.adr(X1, s_def_search)
        p.label(".inp_lbl")
        p.str(X1, SP, 16)
        p.mov(X0, X1); p.bl("strlen")
        p.cmp_imm(X0, 32); p.mov_imm(X2, 32); p.csel(X0, X2, X0, "hi")
        p.str(X0, SP, 24)
        # Copy label into BUF_TEXT_POOL at ST_TEXT_POOL_POS
        p.ldr(X9, STATE, ST_TEXT_POOL_POS)
        p.ldr(X10, STATE, ST_PTR_TEXT_POOL); p.add(X0, X10, X9)
        p.ldr(X1, SP, 16); p.ldr(X2, SP, 24)
        p.add(X9, X9, X2); p.str(X9, STATE, ST_TEXT_POOL_POS)
        p.str(X0, SP, 16); p.bl("memcpy")
        p.ldr(X9, SP, 0); p.ldr(X10, SP, 8)
        p.mov_imm(W0, CMD_TEXT); p.add_imm(W1, W9, 10); p.add_imm(W2, W10, 7)
        p.ldr(X3, SP, 24); p.lsl_imm(W3, W3, 3); p.mov_imm(W4, 16)
        p.mov_imm(W5, 0x0094A3B8); p.mov_imm(W7, 0x00FFFFFF); p.cmp_imm(X26, 0); p.csel(W5, W7, W5, "ne")
        p.mov_imm(W6, COLOR_NONE); p.bl("emit_draw_cmd")
        p.cmp_imm(X0, 0); p.blt(".inp_reg")
        p.ldr(X1, STATE, ST_PTR_DRAW_CMDS); p.add(X1, X1, X0, "lsl", 6)
        p.ldr(X2, SP, 16); p.str(X2, X1, CMD_OFF_PTR)
        p.ldr(X2, SP, 24); p.str(W2, X1, CMD_OFF_LEN)
        p.mov_imm(W2, 8);  p.str(W2, X1, CMD_OFF_CHARW)
        p.mov_imm(W2, -1); p.str(W2, X1, CMD_OFF_LINKIDX)
        p.mov_imm(W2, 0); p.mov_imm(W3, FLG_BOLD); p.cmp_imm(X26, 0); p.csel(W2, W3, W2, "ne")
        p.str(W2, X1, CMD_OFF_FLAGS)

        # Register interactive form widget slot in BUF_URL_INPUT + FORM_INP_OFF + idx*256
        p.label(".inp_reg")
        p.ldr(X0, STATE, ST_INP_CNT)
        p.cmp_imm(X0, CAP_FORM_INP); p.bhs(".inp_adv")
        p.add_imm(X1, X0, 1); p.str(X1, STATE, ST_INP_CNT)
        p.ldr(X27, STATE, ST_PTR_URL_INPUT); p.add_imm(X27, X27, FORM_INP_OFF)
        p.add(X27, X27, X0, "lsl", 8)
        p.mov(X0, X27); p.mov_imm(X1, 0); p.mov_imm(X2, 256); p.bl("memset")
        p.ldr(X9, SP, 0); p.ldr(X10, SP, 8)
        p.str(W9, X27, INP_OFF_X); p.str(W10, X27, INP_OFF_Y)
        p.str(W25, X27, INP_OFF_W); p.mov_imm(W0, 30); p.str(W0, X27, INP_OFF_H)
        # INP_OFF_SUBMIT flags: bit 0 = is_submit, bit 1 = is_post!
        p.ldr(X0, X24, LV_FORM_POST)
        p.orr(W0, W26, W0, "lsl", 1)
        p.str(W0, X27, INP_OFF_SUBMIT)
        # Name (default "q" if empty)
        p.mov_imm(X9, LAY_NAME_BUF); p.add(X1, X23, X9); p.ldrb(W0, X1, 0)
        p.cbnz(W0, ".inp_nm"); p.adr(X1, s_def_q)
        p.label(".inp_nm")
        p.add_imm(X0, X27, INP_OFF_NAME); p.bl("strcpy_end")
        # Enclosing <form action="...">
        p.add_imm(X0, X27, INP_OFF_ACTION); p.mov_imm(X9, LAY_FORM_ACTION); p.add(X1, X23, X9); p.bl("strcpy_end")
        # Initial value (for text inputs)
        p.cbnz(X26, ".inp_adv")
        p.add_imm(X0, X27, INP_OFF_VAL); p.mov_imm(X9, LAY_VAL_BUF); p.add(X1, X23, X9); p.bl("strcpy_end")
        p.add_imm(X1, X27, INP_OFF_VAL); p.sub(X0, X0, X1); p.str(W0, X27, INP_OFF_VLEN)

        p.label(".inp_adv")
        p.ldr(X9, SP, 0); p.add(X9, X9, X25); p.add_imm(X9, X9, 10); p.str(X9, X24, LV_CUR_X)
        p.ldr(X0, X24, LV_LINE_H); p.cmp_imm(X0, 34); p.mov_imm(X1, 34); p.csel(X0, X1, X0, "lo")
        p.str(X0, X24, LV_LINE_H)
        p.str(XZR, X24, LV_AT_LINE_START)
        p.mov_imm(X0, -1); p.str(X0, X24, LV_LINE_CMD_IDX)
        p.b(".done")

        # ---- Push new element frame onto style stack ----
        p.label(".push_element")
        # HTML5 implicit sibling close: <dt>/<dd> close prior <dt>/<dd>; <li>/<p>/<tr>/<td>/<th> close same!
        p.ldr(X25, X24, LV_DEPTH)
        p.cmp_imm(X25, 1); p.blt(".no_autoclose")
        p.bl("_lay_top_frame")
        p.mov(X26, X0)                 # X26 = current top frame tag name
        # Check if opening <dt> or <dd> while top is <dt> or <dd>
        p.mov(X0, X19); p.adr(X1, t_dt); p.bl("strcmp"); p.cbz(X0, ".ac_dtdd")
        p.mov(X0, X19); p.adr(X1, t_dd); p.bl("strcmp"); p.cbnz(X0, ".ac_same")
        p.label(".ac_dtdd")
        p.mov(X0, X26); p.adr(X1, t_dt); p.bl("strcmp"); p.cbz(X0, ".do_ac")
        p.mov(X0, X26); p.adr(X1, t_dd); p.bl("strcmp"); p.cbz(X0, ".do_ac")
        p.b(".no_autoclose")
        p.label(".ac_same")
        p.mov(X0, X19); p.mov(X1, X26); p.bl("strcmp"); p.cbnz(X0, ".no_autoclose")
        p.mov(X0, X19); p.adr(X1, lbl_ac_same); p.bl("_in_tag_list")
        p.cbnz(X0, ".do_ac")
        p.b(".no_autoclose")
        p.label(".do_ac")
        p.mov(X0, X26)
        p.bl("_lay_handle_close_tag")
        p.label(".no_autoclose")

        p.ldr(X25, X24, LV_DEPTH)
        p.cmp_imm(X25, 62); p.bhs(".done")
        # Parent frame = X26, Child frame = X27
        p.mov_imm(X9, SF_SIZE)
        p.mul(X26, X25, X9)
        p.mov_imm(X10, LAY_STACK_BASE)
        p.add(X26, X23, X10)
        p.add(X26, X26, X25, "lsl", 6) # wait: SF_SIZE=96! Let's compute exact!
        # Recompute cleanly: base + depth * 96
        p.mov_imm(X9, SF_SIZE)
        p.mul(X9, X25, X9)
        p.add(X26, X23, X10)
        p.add(X26, X26, X9)            # X26 = parent frame
        p.add_imm(X27, X26, SF_SIZE)   # X27 = child frame

        # Inherit parent frame verbatim first
        p.mov(X0, X27); p.mov(X1, X26); p.mov_imm(X2, SF_SIZE); p.bl("memcpy")
        # Store child tag name (max 15 chars)
        p.mov(X0, X27); p.mov(X1, X19); p.mov_imm(X2, 15); p.bl("memcpy")
        p.strb(WZR, X27, 15)
        # Reset non-inherited per-box fields
        p.mov_imm(W0, COLOR_NONE); p.str(W0, X27, SF_BG)
        p.str(WZR, X27, SF_DISP)
        p.mov_imm(W0, -1); p.str(W0, X27, SF_BG_CMD); p.str(W0, X27, SF_BD_CMD)
        p.str(WZR, X27, SF_PAD_Y); p.str(WZR, X27, SF_MAR_Y)
        p.str(WZR, X27, SF_BD_W); p.str(WZR, X27, SF_LIST_CNT)

        # Increment depth unless self-closing (we pop self-closing at end)
        p.add_imm(X25, X25, 1)
        p.str(X25, X24, LV_DEPTH)

        # Hidden tags: head, script, noscript, svg, template (table-driven!)
        p.mov(X0, X19); p.adr(X1, lbl_hidden_tags); p.bl("_in_tag_list")
        p.cbnz(X0, ".mark_hidden")

        # If already inside hidden subtree, stop here!
        p.ldr(X0, X24, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".done")

        # Record HTML id="..." anchor in LAY_ANCHORS for #fragment navigation!
        p.mov_imm(X9, LAY_ID_BUF); p.add(X0, X23, X9)
        p.ldrb(W1, X0, 0)
        p.cbz(W1, ".after_anchor")
        p.ldr(X2, X24, LV_ANCHOR_CNT)
        p.cmp_imm(X2, CAP_ANCHORS); p.bhs(".after_anchor")
        p.add_imm(X3, X2, 1); p.str(X3, X24, LV_ANCHOR_CNT)
        p.mov_imm(X9, LAY_ANCHORS); p.add(X3, X23, X9)
        p.add(X3, X3, X2, "lsl", 5)    # anchor entry ptr (32B)
        p.ldr(X4, X24, LV_CUR_Y); p.str(X4, X3, ANC_OFF_Y)
        p.mov(X1, X0); p.mov(X0, X3); p.mov_imm(X2, 23)
        p.str(X3, SP, 0); p.bl("memcpy"); p.ldr(X3, SP, 0)
        p.strb(WZR, X3, 23)
        p.label(".after_anchor")

        # ---- Match CSS rules + inline style="" into LAY_TEMP_PROPS ----
        p.mov_imm(X9, LAY_TEMP_PROPS)
        p.add(X26, X23, X9)            # X26 = temp_props (RULE_SIZE=128)
        p.mov(X0, X19)
        p.mov_imm(X9, LAY_CLASS_BUF); p.add(X1, X23, X9)
        p.mov_imm(X9, LAY_ID_BUF);    p.add(X2, X23, X9)
        p.mov(X3, X26)
        p.bl("css_match_element")

        # Apply inline style="..." on top of stylesheet rules
        p.mov_imm(X9, LAY_STYLE_BUF); p.add(X0, X23, X9)
        p.ldrb(W1, X0, 0)
        p.cbz(W1, ".chk_bgattr")
        p.bl("strlen")
        p.mov(X1, X0)
        p.mov_imm(X9, LAY_STYLE_BUF); p.add(X0, X23, X9)
        p.mov(X2, X26)
        p.bl("css_apply_decl_block")

        # Apply legacy HTML bgcolor="..." attribute (e.g. Hacker News!)
        p.label(".chk_bgattr")
        p.mov_imm(X9, LAY_BGATTR_BUF); p.add(X0, X23, X9)
        p.ldrb(W1, X0, 0)
        p.cbz(W1, ".ua_defaults")
        p.bl("strlen")
        p.mov(X1, X0)
        p.mov_imm(X9, LAY_BGATTR_BUF); p.add(X0, X23, X9)
        p.bl("parse_css_color")
        p.cbz(X1, ".ua_defaults")
        p.str(W0, X26, RULE_OFF_BG)
        p.ldr(W2, X26, RULE_OFF_MASK)
        p.orr_imm(W2, W2, CSS_M_BG)
        p.str(W2, X26, RULE_OFF_MASK)

        # ---- User-Agent Default Tag Styles ----
        p.label(".ua_defaults")
        # Default per-element local margins/padding/indent stored on stack:
        # [SP+24]=mar_top, [SP+32]=pad_x, [SP+40]=pad_y, [SP+48]=extra_indent, [SP+56]=is_bq
        p.str(XZR, SP, 24); p.str(XZR, SP, 32); p.str(XZR, SP, 40)
        p.str(XZR, SP, 48); p.str(XZR, SP, 56)

        is_tag(t_body,       ".ua_body")
        is_tag(t_h1,         ".ua_h1")
        is_tag(t_h2,         ".ua_h2")
        is_tag(t_h3,         ".ua_h3")
        is_tag(t_h4,         ".ua_h4")
        is_tag(t_h5,         ".ua_h4")
        is_tag(t_h6,         ".ua_h4")
        is_tag(t_p,          ".ua_p")
        p.mov(X0, X19); p.adr(X1, lbl_block_divs); p.bl("_in_tag_list")
        p.cbnz(X0, ".ua_div")
        is_tag(t_dt,         ".ua_h4")
        is_tag(t_dd,         ".ua_dd")
        is_tag(t_ul,         ".ua_ul")
        is_tag(t_ol,         ".ua_ol")
        is_tag(t_li,         ".ua_li")
        is_tag(t_pre,        ".ua_pre")
        is_tag(t_code,       ".ua_code")
        is_tag(t_blockquote, ".ua_bq")
        is_tag(t_table,      ".ua_table")
        is_tag(t_tr,         ".ua_tr")
        is_tag(t_td,         ".ua_td")
        is_tag(t_th,         ".ua_th")
        is_tag(t_a,          ".ua_a")
        is_tag(t_b,          ".ua_b")
        is_tag(t_strong,     ".ua_b")
        is_tag(t_i,          ".ua_i")
        is_tag(t_em,         ".ua_i")
        is_tag(t_u,          ".ua_u")
        is_tag(t_mark,       ".ua_mark")
        p.b(".apply_css")

        p.label(".ua_body")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        # If CSS set body background-color, update ST_PAGE_BG & adjust default text contrast!
        p.ldr(W0, X26, RULE_OFF_MASK)
        p.tst_imm(W0, CSS_M_BG); p.beq(".apply_css")
        p.ldr(W1, X26, RULE_OFF_BG)
        p.mov_imm(W2, COLOR_NONE)
        p.cmp(W1, W2); p.beq(".apply_css")
        p.str(X1, STATE, ST_PAGE_BG)
        # Compute simple brightness = R + G + B; if > 380 it's a light page -> dark text!
        p.ubfx(W2, W1, 16, 8)
        p.ubfx(W3, W1, 8, 8)
        p.and_imm(W4, W1, 0xFF)
        p.add(W2, W2, W3); p.add(W2, W2, W4)
        p.cmp_imm(W2, 380); p.bls(".apply_css")
        p.mov_imm(X0, 1); p.str(X0, X24, LV_IS_LIGHT_PG)
        p.mov_imm(W0, DEFAULT_LITE_FG); p.str(W0, X27, SF_COLOR)
        p.b(".apply_css")

        p.label(".ua_h1")
        p.mov_imm(W0, 1);  p.str(W0, X27, SF_DISP)
        p.mov_imm(W0, 16); p.str(W0, X27, SF_CHARW)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_BOLD); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 14); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.b(".apply_css")

        p.label(".ua_h2")
        p.mov_imm(W0, 1);  p.str(W0, X27, SF_DISP)
        p.mov_imm(W0, 12); p.str(W0, X27, SF_CHARW)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_BOLD); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 12); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.b(".apply_css")

        p.label(".ua_h3")
        p.mov_imm(W0, 1);  p.str(W0, X27, SF_DISP)
        p.mov_imm(W0, 10); p.str(W0, X27, SF_CHARW)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_BOLD); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 10); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.b(".apply_css")

        p.label(".ua_h4")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(W0, 8); p.str(W0, X27, SF_CHARW)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_BOLD); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 8); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.b(".apply_css")

        p.label(".ua_p")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(X0, 10); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.b(".apply_css")

        p.label(".ua_div")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.b(".apply_css")

        p.label(".ua_dd")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(X0, 24); p.str(X0, SP, 48)
        p.b(".apply_css")

        p.label(".ua_ul")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.ldr(W0, X27, SF_FLAGS); p.and_imm(W0, W0, ~FLG_LIST_OL & 0xFFFFFFFF); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 6);  p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.mov_imm(X0, 24); p.str(X0, SP, 48)
        p.b(".apply_css")

        p.label(".ua_ol")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_LIST_OL); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 6);  p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.mov_imm(X0, 28); p.str(X0, SP, 48)
        p.b(".apply_css")

        p.label(".ua_li")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(X0, 4); p.str(X0, SP, 24)
        p.b(".apply_css")

        p.label(".ua_pre")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(W0, 8); p.str(W0, X27, SF_CHARW)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_PRE | FLG_CODE); p.str(W0, X27, SF_FLAGS)
        # Subtle code-block box
        p.ldr(X0, X24, LV_IS_LIGHT_PG)
        p.mov_imm(W1, 0x1E293B); p.mov_imm(W2, 0xE2E8F0)
        p.cmp_imm(X0, 0); p.csel(W1, W2, W1, "ne")
        p.str(W1, X27, SF_BG)
        p.mov_imm(W1, 1); p.str(W1, X27, SF_BD_W)
        p.mov_imm(W1, 0x475569); p.str(W1, X27, SF_BD_COL)
        p.mov_imm(X0, 10); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.mov_imm(X0, 12); p.str(X0, SP, 32)
        p.mov_imm(X0, 10); p.str(X0, SP, 40)
        p.b(".apply_css")

        p.label(".ua_code")
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_CODE); p.str(W0, X27, SF_FLAGS)
        p.ldr(X0, X24, LV_IS_LIGHT_PG)
        p.mov_imm(W1, 0x7DD3FC); p.mov_imm(W2, 0x0F766E)
        p.cmp_imm(X0, 0); p.csel(W1, W2, W1, "ne")
        p.str(W1, X27, SF_COLOR)
        p.b(".apply_css")

        p.label(".ua_bq")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_ITALIC); p.str(W0, X27, SF_FLAGS)
        p.mov_imm(X0, 10); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.mov_imm(X0, 20); p.str(X0, SP, 48)
        p.mov_imm(X0, 12); p.str(X0, SP, 32)
        p.mov_imm(X0, 8);  p.str(X0, SP, 40)
        p.mov_imm(X0, 1);  p.str(X0, SP, 56)  # is_bq accent bar!
        p.b(".apply_css")

        p.label(".ua_table")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(X0, 6); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.b(".apply_css")

        p.label(".ua_tr")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(X0, 2); p.str(X0, SP, 24)
        p.b(".apply_css")

        p.label(".ua_td")
        # If <td bgcolor="..."> / CSS bg is set (e.g. colored header/table cell), render as padded block!
        p.ldr(W0, X26, RULE_OFF_MASK)
        p.tst_imm(W0, CSS_M_BG); p.beq(".td_inl")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_DISP)
        p.mov_imm(X0, 4); p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)
        p.mov_imm(X0, 10); p.str(X0, SP, 32)
        p.mov_imm(X0, 6); p.str(X0, SP, 40)
        p.b(".apply_css")
        p.label(".td_inl")
        p.mov_imm(X0, 1); p.str(X0, X24, LV_NEED_SPACE)
        p.b(".apply_css")

        p.label(".ua_th")
        p.mov_imm(X0, 1); p.str(X0, X24, LV_NEED_SPACE)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_BOLD); p.str(W0, X27, SF_FLAGS)
        p.b(".apply_css")

        p.label(".ua_a")
        p.mov_imm(X9, LAY_HREF_BUF); p.add(X1, X23, X9)
        p.ldrb(W0, X1, 0)
        p.cbz(W0, ".apply_css")
        # Copy href into LAY_ACTIVE_HREF and activate link styling!
        p.mov_imm(X9, LAY_ACTIVE_HREF); p.add(X0, X23, X9)
        p.bl("strcpy_end")
        p.mov_imm(W0, 1); p.str(W0, X27, SF_LINK_ACTIVE)
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_LINK | FLG_UNDERLINE); p.str(W0, X27, SF_FLAGS)
        # Contrast-aware link color using perceptual luma (R*3 + G*6 + B): dark text -> deep blue; light text -> cyan!
        p.ldr(W0, X27, SF_COLOR)
        p.ubfx(W1, W0, 16, 8); p.ubfx(W2, W0, 8, 8); p.and_imm(W3, W0, 0xFF)
        p.add(W1, W1, W1, "lsl", 1)    # R*3
        p.add(W2, W2, W2, "lsl", 1)    # G*3
        p.add(W1, W1, W2, "lsl", 1)    # R*3 + G*6
        p.add(W1, W1, W3)              # R*3 + G*6 + B
        p.mov_imm(W2, DEFAULT_DARK_LK); p.mov_imm(W3, DEFAULT_LITE_LK)
        p.cmp_imm(W1, 1100); p.csel(W2, W3, W2, "lo")
        p.str(W2, X27, SF_COLOR)
        p.b(".apply_css")

        p.label(".ua_b")
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_BOLD); p.str(W0, X27, SF_FLAGS)
        p.b(".apply_css")

        p.label(".ua_i")
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_ITALIC); p.str(W0, X27, SF_FLAGS)
        p.b(".apply_css")

        p.label(".ua_u")
        p.ldr(W0, X27, SF_FLAGS); p.orr_imm(W0, W0, FLG_UNDERLINE); p.str(W0, X27, SF_FLAGS)
        p.b(".apply_css")

        p.label(".ua_mark")
        p.mov_imm(W0, 0x0F172A); p.str(W0, X27, SF_COLOR)
        p.b(".apply_css")

        # ---- Apply matched CSS properties from X26 onto child frame X27 ----
        p.label(".apply_css")
        p.ldr(W25, X26, RULE_OFF_MASK)

        # display: none?
        p.tst_imm(W25, CSS_M_DISP); p.beq(".c_col")
        p.ldr(W0, X26, RULE_OFF_DISP)
        p.cmp_imm(W0, 2); p.beq(".mark_hidden")
        p.str(W0, X27, SF_DISP)

        p.label(".c_col")
        p.tst_imm(W25, CSS_M_COLOR); p.beq(".c_bg")
        p.ldr(W0, X26, RULE_OFF_COLOR)
        p.mov_imm(W1, COLOR_NONE); p.cmp(W0, W1); p.beq(".c_bg")
        p.str(W0, X27, SF_COLOR)

        p.label(".c_bg")
        p.tst_imm(W25, CSS_M_BG); p.beq(".c_fs")
        p.ldr(W0, X26, RULE_OFF_BG)
        p.str(W0, X27, SF_BG)
        # Perceptual luma (R*3 + G*6 + B > 1100) picks dark text on bright backgrounds (white/ivory/orange/yellow)
        p.mov_imm(W1, COLOR_NONE); p.cmp(W0, W1); p.beq(".c_fs")
        p.tst_imm(W25, CSS_M_COLOR); p.bne(".c_fs")
        p.ubfx(W2, W0, 16, 8); p.ubfx(W3, W0, 8, 8); p.and_imm(W4, W0, 0xFF)
        p.add(W2, W2, W2, "lsl", 1)    # R*3
        p.add(W3, W3, W3, "lsl", 1)    # G*3
        p.add(W2, W2, W3, "lsl", 1)    # R*3 + G*6
        p.add(W2, W2, W4)              # R*3 + G*6 + B
        p.cmp_imm(W2, 1100); p.bls(".c_bg_dark")
        p.mov_imm(W1, DEFAULT_LITE_FG); p.str(W1, X27, SF_COLOR); p.b(".c_fs")
        p.label(".c_bg_dark")
        p.mov_imm(W1, DEFAULT_DARK_FG); p.str(W1, X27, SF_COLOR)

        p.label(".c_fs")
        p.tst_imm(W25, CSS_M_FSIZE); p.beq(".c_bold")
        p.ldr(W0, X26, RULE_OFF_FSIZE)
        # Map pixel font-size to char_w: >=28 -> 16, >=22 -> 12, >=18 -> 10, else 8
        p.mov_imm(W1, 8)
        p.cmp_imm(W0, 18); p.blo(".c_fs_st")
        p.mov_imm(W1, 10)
        p.cmp_imm(W0, 22); p.blo(".c_fs_st")
        p.mov_imm(W1, 12)
        p.cmp_imm(W0, 28); p.blo(".c_fs_st")
        p.mov_imm(W1, 16)
        p.label(".c_fs_st")
        p.str(W1, X27, SF_CHARW)

        p.label(".c_bold")
        p.tst_imm(W25, CSS_M_BOLD); p.beq(".c_mar")
        p.ldr(W0, X26, RULE_OFF_BOLD)
        p.cbz(W0, ".c_mar")
        p.ldr(W1, X27, SF_FLAGS); p.orr_imm(W1, W1, FLG_BOLD); p.str(W1, X27, SF_FLAGS)

        p.label(".c_mar")
        p.tst_imm(W25, CSS_M_MAR_Y); p.beq(".c_pad")
        p.ldr(W0, X26, RULE_OFF_MAR_Y)
        # Clamp huge margins so content stays nicely visible
        p.cmp_imm(W0, 80); p.mov_imm(W1, 80); p.csel(W0, W1, W0, "hi")
        p.str(X0, SP, 24); p.str(W0, X27, SF_MAR_Y)

        p.label(".c_pad")
        p.tst_imm(W25, CSS_M_PAD_Y); p.beq(".c_padx")
        p.ldr(W0, X26, RULE_OFF_PAD_Y)
        p.cmp_imm(W0, 48); p.mov_imm(W1, 48); p.csel(W0, W1, W0, "hi")
        p.str(X0, SP, 40)
        p.label(".c_padx")
        p.tst_imm(W25, CSS_M_PAD_X); p.beq(".c_bd")
        p.ldr(W0, X26, RULE_OFF_PAD_X)
        p.cmp_imm(W0, 48); p.mov_imm(W1, 48); p.csel(W0, W1, W0, "hi")
        p.str(X0, SP, 32)

        p.label(".c_bd")
        p.tst_imm(W25, CSS_M_BD); p.beq(".c_layout")
        p.ldr(W0, X26, RULE_OFF_BDW);   p.str(W0, X27, SF_BD_W)
        p.ldr(W0, X26, RULE_OFF_BDCOL); p.str(W0, X27, SF_BD_COL)

        # ---- Block Box Positioning, Background & Border Emission ----
        p.label(".c_layout")
        p.ldr(W0, X27, SF_DISP)
        p.cbz(W0, ".chk_self_close")   # inline element: no block break!

        # Check if parent frame (X27 - SF_SIZE) is a display:flex row container!
        p.sub_imm(X15, X27, SF_SIZE)
        p.ldr(W0, X15, SF_DISP)
        p.cmp_imm(W0, 3); p.bne(".normal_block_pos")

        # --- Direct child of display:flex parent: lay out horizontally in row! ---
        p.ldrsw(X9, X15, SF_FLEX_CUR_X)  # candidate left X
        p.ldrsw(X10, X15, SF_RIGHT_X)    # parent right limit
        # Determine child width: CSS width if set, else (parent_w - 32) / 3
        p.tst_imm(W25, CSS_M_WIDTH); p.beq(".flex_auto_w")
        p.ldr(W12, X26, RULE_OFF_WIDTH); p.b(".flex_place")
        p.label(".flex_auto_w")
        p.ldrsw(X13, X15, SF_LEFT_X)
        p.sub(X12, X10, X13); p.sub_imm(X12, X12, 32)
        p.mov_imm(X14, 3); p.udiv(X12, X12, X14)
        p.label(".flex_place")
        # Wrap to next flex row if X9 + width > parent.right_x and not at left_x
        p.add(X13, X9, X12)
        p.cmp(X13, X10); p.ble(".flex_fits")
        p.ldrsw(X14, X15, SF_LEFT_X)
        p.cmp(X9, X14); p.ble(".flex_fits")
        p.mov(X9, X14)
        p.ldrsw(X11, X15, SF_FLEX_MAX_Y); p.add_imm(X11, X11, 14)
        p.str(W9, X15, SF_FLEX_CUR_X)
        p.str(W11, X15, SF_FLEX_ROW_Y)
        p.label(".flex_fits")
        p.add(X10, X9, X12)
        p.ldrsw(X11, X15, SF_FLEX_ROW_Y)
        p.str(X11, X24, LV_CUR_Y)
        p.str(X9, X24, LV_CUR_X)
        p.mov_imm(X0, 1); p.str(X0, X24, LV_AT_LINE_START)
        p.str(XZR, X24, LV_LINE_H)
        p.mov_imm(X0, -1); p.str(X0, X24, LV_LINE_CMD_IDX)
        p.b(".box_bounds_ok")

        p.label(".normal_block_pos")
        # Finish any previous line + add top margin
        p.ldr(X0, SP, 24)
        p.bl("_lay_newline")

        # Compute box horizontal bounds [box_left, box_right]
        p.ldrsw(X9, X27, SF_LEFT_X)    # X9 = box_left
        p.ldrsw(X10, X27, SF_RIGHT_X)  # X10 = box_right
        p.ldr(X11, SP, 48)             # extra indent (ul/ol/blockquote)
        p.add(X9, X9, X11)

        # Horizontal margin (or auto centering if CSS width is specified!)
        p.tst_imm(W25, CSS_M_WIDTH); p.beq(".chk_mx")
        p.ldr(W12, X26, RULE_OFF_WIDTH)
        p.sub(X13, X10, X9)            # avail width
        p.cmp(X12, X13); p.bhs(".chk_mx")
        # If margin-x is auto (0xFFFF), center box!
        p.tst_imm(W25, CSS_M_MAR_X); p.beq(".set_w_left")
        p.ldr(W14, X26, RULE_OFF_MAR_X)
        p.mov_imm(W15, 0xFFFF)
        p.cmp(W14, W15); p.bne(".set_w_left")
        p.sub(X14, X13, X12)
        p.lsr_imm(X14, X14, 1)
        p.add(X9, X9, X14)
        p.add(X10, X9, X12)
        p.b(".box_bounds_ok")
        p.label(".set_w_left")
        p.add(X10, X9, X12)
        p.b(".box_bounds_ok")

        p.label(".chk_mx")
        p.tst_imm(W25, CSS_M_MAR_X); p.beq(".box_bounds_ok")
        p.ldr(W14, X26, RULE_OFF_MAR_X)
        p.mov_imm(W15, 0xFFFF); p.cmp(W14, W15); p.beq(".box_bounds_ok")
        p.cmp_imm(W14, 80); p.mov_imm(W15, 80); p.csel(W14, W15, W14, "hi")
        p.add(X9, X9, X14)
        p.sub(X10, X10, X14)

        p.label(".box_bounds_ok")
        # Ensure min box width >= 120px
        p.add_imm(X11, X9, 120)
        p.cmp(X10, X11); p.csel(X10, X11, X10, "lt")

        p.ldr(X11, X24, LV_CUR_Y)
        p.str(W11, X27, SF_BOX_TOP_Y)

        # Skip emitting FILL_RECT for <body> itself (ST_PAGE_BG paints full viewport)
        p.mov(X0, X19); p.adr(X1, t_body); p.bl("strcmp")
        p.cbz(X0, ".set_inner")

        # Emit FILL_RECT if SF_BG != COLOR_NONE
        p.ldr(W6, X27, SF_BG)
        p.mov_imm(W1, COLOR_NONE)
        p.cmp(W6, W1); p.beq(".try_border")
        p.mov_imm(W0, CMD_FILL_RECT)
        p.mov(W1, W9)                  # x
        p.mov(W2, W11)                 # y
        p.sub(W3, W10, W9)             # w
        p.mov_imm(W4, 0)               # h (backpatched on close tag!)
        p.mov_imm(W5, 0)
        # W6 = bg
        p.str(X9, SP, 0); p.str(X10, SP, 8); p.str(X11, SP, 16)
        p.bl("emit_draw_cmd")
        p.ldr(X9, SP, 0); p.ldr(X10, SP, 8); p.ldr(X11, SP, 16)
        p.str(W0, X27, SF_BG_CMD)

        # Emit BORDER_RECT if SF_BD_W > 0 or blockquote accent bar!
        p.label(".try_border")
        p.ldr(W12, X27, SF_BD_W)
        p.cbnz(W12, ".emit_bd")
        p.ldr(X13, SP, 56)             # blockquote accent bar?
        p.cbz(X13, ".set_inner")
        # Emit thin 4px left accent fill rect for blockquote!
        p.mov_imm(W0, CMD_FILL_RECT)
        p.mov(W1, W9); p.mov(W2, W11); p.mov_imm(W3, 4); p.mov_imm(W4, 0)
        p.mov_imm(W5, 0); p.mov_imm(W6, 0x38BDF8)
        p.str(X9, SP, 0); p.str(X10, SP, 8); p.str(X11, SP, 16)
        p.bl("emit_draw_cmd")
        p.ldr(X9, SP, 0); p.ldr(X10, SP, 8); p.ldr(X11, SP, 16)
        p.str(W0, X27, SF_BD_CMD)
        p.b(".set_inner")

        p.label(".emit_bd")
        p.mov_imm(W0, CMD_BORDER_RECT)
        p.mov(W1, W9); p.mov(W2, W11); p.sub(W3, W10, W9); p.mov_imm(W4, 0)
        p.ldr(W5, X27, SF_BD_COL); p.mov_imm(W6, COLOR_NONE)
        p.str(X9, SP, 0); p.str(X10, SP, 8); p.str(X11, SP, 16)
        p.bl("emit_draw_cmd")
        p.ldr(X9, SP, 0); p.ldr(X10, SP, 8); p.ldr(X11, SP, 16)
        p.str(W0, X27, SF_BD_CMD)
        p.cmp_imm(X0, 0); p.blt(".set_inner")
        p.ldr(X1, STATE, ST_PTR_DRAW_CMDS)
        p.add(X1, X1, X0, "lsl", 6)
        p.ldr(W2, X27, SF_BD_W)
        p.str(W2, X1, CMD_OFF_EXTRA)

        # Apply inner padding to child content bounds
        p.label(".set_inner")
        p.ldr(X12, SP, 32)             # pad_x
        p.ldr(X13, SP, 40)             # pad_y
        p.add(X9, X9, X12)
        p.sub(X10, X10, X12)
        p.add_imm(X14, X9, 80)
        p.cmp(X10, X14); p.csel(X10, X14, X10, "lt")
        p.str(W9, X27, SF_LEFT_X)
        p.str(W10, X27, SF_RIGHT_X)
        p.str(W13, X27, SF_PAD_Y)
        p.add(X11, X11, X13)
        p.str(X11, X24, LV_CUR_Y)
        p.str(X9, X24, LV_CUR_X)
        # If this element itself is display:flex, initialize its flex row state!
        p.ldr(W0, X27, SF_DISP)
        p.cmp_imm(W0, 3); p.bne(".after_flex_init")
        p.str(W9, X27, SF_FLEX_CUR_X)
        p.str(W11, X27, SF_FLEX_ROW_Y)
        p.str(W11, X27, SF_FLEX_MAX_Y)
        p.label(".after_flex_init")

        # If <li>, emit bullet "* " or numbered "1. " right now!
        p.mov(X0, X19); p.adr(X1, t_li); p.bl("strcmp")
        p.cbnz(X0, ".chk_self_close")
        p.ldr(W0, X27, SF_FLAGS)
        p.tst_imm(W0, FLG_LIST_OL); p.bne(".li_ol")
        p.adr(X0, s_bullet); p.mov_imm(X1, 2); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.b(".chk_self_close")
        p.label(".li_ol")
        # Increment parent <ol>'s SF_LIST_CNT (parent is at X27 - SF_SIZE)
        p.sub_imm(X1, X27, SF_SIZE)
        p.ldr(W2, X1, SF_LIST_CNT)
        p.add_imm(W2, W2, 1)
        p.str(W2, X1, SF_LIST_CNT)
        p.mov(X0, SP); p.mov(X1, X2); p.bl("itoa_u64")
        p.mov(X1, X0); p.mov(X0, SP); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.adr(X0, s_dotsp); p.mov_imm(X1, 2); p.mov_imm(X2, 0); p.bl("_lay_emit_word")
        p.b(".chk_self_close")

        p.label(".mark_hidden")
        p.ldr(X0, X24, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".chk_self_close")
        p.ldr(X0, X24, LV_DEPTH)
        p.str(X0, X24, LV_HIDDEN_DEPTH)

        p.label(".chk_self_close")
        p.cbz(X22, ".done")
        p.mov(X0, X19)
        p.bl("_lay_handle_close_tag")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)

    # ==================================================================
    # _lay_handle_close_tag(tag_ptr=X0)
    # Pops matching style frame, backpatches FILL_RECT / BORDER_RECT heights, adds bottom margin.
    # ==================================================================
    with p.func("_lay_handle_close_tag"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0)
        p.ldr(X20, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_VARS)
        p.add(X21, X20, X9)            # X21 = LV

        # </title> or </style>
        p.mov(X0, X19); p.adr(X1, t_title); p.bl("strcmp")
        p.cbnz(X0, ".chk_cstyle")
        p.str(XZR, X21, LV_IN_TITLE)
        p.b(".done")

        p.label(".chk_cstyle")
        p.mov(X0, X19); p.adr(X1, t_style); p.bl("strcmp")
        p.cbnz(X0, ".search_stack")
        p.str(XZR, X21, LV_IN_STYLE)
        p.b(".done")

        # Search down the stack (up to 6 frames) for matching tag name so unclosed tags recover cleanly!
        p.label(".search_stack")
        p.ldr(X22, X21, LV_DEPTH)      # cur depth
        p.mov(X23, X22)                # probe depth
        p.mov_imm(X24, 0)              # steps
        p.label(".find_loop")
        p.cmp_imm(X23, 1); p.blt(".done")
        p.cmp_imm(X24, 8); p.bhs(".done")
        p.mov_imm(X9, SF_SIZE)
        p.mul(X9, X23, X9)
        p.mov_imm(X10, LAY_STACK_BASE)
        p.add(X0, X20, X10)
        p.add(X0, X0, X9)
        p.mov(X1, X19)
        p.bl("strcmp")
        p.cbz(X0, ".pop_to")
        p.sub_imm(X23, X23, 1)
        p.add_imm(X24, X24, 1)
        p.b(".find_loop")

        # Pop frames from X22 down to X23 inclusive
        p.label(".pop_to")
        p.label(".pop_loop")
        p.cmp(X22, X23); p.blt(".done")
        p.mov_imm(X9, SF_SIZE)
        p.mul(X9, X22, X9)
        p.mov_imm(X10, LAY_STACK_BASE)
        p.add(X24, X20, X10)
        p.add(X24, X24, X9)            # X24 = frame being popped

        # Un-hide if we popped the hidden root
        p.ldr(X0, X21, LV_HIDDEN_DEPTH)
        p.cmp(X0, X22); p.bne(".pop_vis")
        p.mov_imm(X0, -1)
        p.str(X0, X21, LV_HIDDEN_DEPTH)
        p.b(".pop_dec")

        p.label(".pop_vis")
        p.ldr(X0, X21, LV_HIDDEN_DEPTH)
        p.cmp_imm(X0, 0); p.bge(".pop_dec")

        p.ldr(W0, X24, SF_DISP)
        p.cbnz(W0, ".pop_block")
        # Inline table cell separator: add 10px gap after </td> / </th> when mid-line
        p.mov(X0, X24); p.adr(X1, t_td); p.bl("strcmp"); p.cbz(X0, ".td_gap")
        p.mov(X0, X24); p.adr(X1, t_th); p.bl("strcmp"); p.cbnz(X0, ".pop_dec")
        p.label(".td_gap")
        p.ldr(X0, X21, LV_AT_LINE_START); p.cbnz(X0, ".pop_dec")
        p.ldr(X9, X21, LV_CUR_X); p.add_imm(X9, X9, 10); p.str(X9, X21, LV_CUR_X)
        p.b(".pop_dec")

        p.label(".pop_block")

        # If closing a display:flex container itself, jump LV_CUR_Y to SF_FLEX_MAX_Y!
        p.cmp_imm(W0, 3); p.bne(".close_blk_nl")
        p.ldrsw(X9, X24, SF_FLEX_MAX_Y)
        p.ldr(X10, X21, LV_CUR_Y)
        p.cmp(X9, X10); p.csel(X10, X9, X10, "gt")
        p.str(X10, X21, LV_CUR_Y)
        p.mov_imm(X0, 1); p.str(X0, X21, LV_AT_LINE_START)

        p.label(".close_blk_nl")
        # Close block: finish line + add pad_y
        p.ldr(W0, X24, SF_PAD_Y)
        p.bl("_lay_newline")

        # Backpatch FILL_RECT and BORDER_RECT heights!
        p.ldr(X9, X21, LV_CUR_Y)
        p.ldrsw(X10, X24, SF_BOX_TOP_Y)
        p.sub(X11, X9, X10)            # box_h
        p.cmp_imm(X11, 20); p.mov_imm(X12, 20); p.csel(X11, X12, X11, "lt")

        p.ldrsw(X12, X24, SF_BG_CMD)
        p.cmp_imm(X12, 0); p.blt(".bp_bd")
        p.ldr(X13, STATE, ST_PTR_DRAW_CMDS)
        p.add(X13, X13, X12, "lsl", 6)
        p.str(W11, X13, CMD_OFF_H)

        p.label(".bp_bd")
        p.ldrsw(X12, X24, SF_BD_CMD)
        p.cmp_imm(X12, 0); p.blt(".add_bm")
        p.ldr(X13, STATE, ST_PTR_DRAW_CMDS)
        p.add(X13, X13, X12, "lsl", 6)
        p.str(W11, X13, CMD_OFF_H)

        p.label(".add_bm")
        # If parent frame (X24 - SF_SIZE) is display:flex, update parent flex_max_y & flex_cur_x!
        p.cmp_imm(X22, 2); p.blt(".add_bm_norm")
        p.sub_imm(X13, X24, SF_SIZE)
        p.ldr(W0, X13, SF_DISP)
        p.cmp_imm(W0, 3); p.bne(".add_bm_norm")
        p.ldr(X9, X21, LV_CUR_Y)
        p.ldrsw(X10, X13, SF_FLEX_MAX_Y)
        p.cmp(X9, X10); p.csel(X10, X9, X10, "gt")
        p.str(W10, X13, SF_FLEX_MAX_Y)
        # Advance parent flex_cur_x past this child's outer right edge + 16px gap
        p.ldrsw(X12, X24, SF_BG_CMD)
        p.cmp_imm(X12, 0); p.blt(".fl_use_rx")
        p.ldr(X14, STATE, ST_PTR_DRAW_CMDS)
        p.add(X14, X14, X12, "lsl", 6)
        p.ldrsw(X10, X14, CMD_OFF_X)
        p.ldrsw(X11, X14, CMD_OFF_W)
        p.add(X10, X10, X11); p.add_imm(X10, X10, 16)
        p.str(W10, X13, SF_FLEX_CUR_X)
        p.b(".pop_dec")
        p.label(".fl_use_rx")
        p.ldrsw(X10, X24, SF_RIGHT_X); p.add_imm(X10, X10, 20)
        p.str(W10, X13, SF_FLEX_CUR_X)
        p.b(".pop_dec")

        p.label(".add_bm_norm")
        # Add bottom margin
        p.ldr(W0, X24, SF_MAR_Y)
        p.ldr(X9, X21, LV_CUR_Y)
        p.add(X9, X9, X0)
        p.str(X9, X21, LV_CUR_Y)

        p.label(".pop_dec")
        p.sub_imm(X22, X22, 1)
        p.str(X22, X21, LV_DEPTH)
        # Restore cursor X to new top frame's left_x if at line start
        p.ldr(X0, X21, LV_AT_LINE_START)
        p.cbz(X0, ".pop_cont")
        p.bl("_lay_top_frame")
        p.ldrsw(X1, X0, SF_LEFT_X)
        p.str(X1, X21, LV_CUR_X)
        p.label(".pop_cont")
        p.b(".pop_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # ==================================================================
    # find_anchor_y(id_str=X0) -> X0: doc_y (>=0) or -1 if not found
    # ==================================================================
    with p.func("find_anchor_y"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)
        p.ldr(X20, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_VARS); p.add(X9, X20, X9)
        p.ldr(X21, X9, LV_ANCHOR_CNT)
        p.mov_imm(X9, LAY_ANCHORS); p.add(X20, X20, X9)
        p.mov_imm(X22, 0)
        p.label(".loop")
        p.cmp(X22, X21); p.bhs(".not_found")
        p.add(X0, X20, X22, "lsl", 5)
        p.mov(X1, X19)
        p.bl("strcmp")
        p.cbnz(X0, ".next")
        p.add(X0, X20, X22, "lsl", 5)
        p.ldr(X0, X0, ANC_OFF_Y)
        p.b(".done")
        p.label(".next")
        p.add_imm(X22, X22, 1); p.b(".loop")
        p.label(".not_found")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ==================================================================
    # _html_tokenize_range(cur=X0, end=X1)
    # Streaming HTML5 tokenizer; callable recursively for JS document.write() output!
    # ==================================================================
    with p.func("_html_tokenize_range"):
        p.prologue([X19, X20, X21, X22, X25, X26])
        p.mov(X19, X0)                 # cur
        p.mov(X20, X1)                 # end
        p.ldr(X21, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_VARS); p.add(X22, X21, X9)

        p.label(".tok_loop")
        p.cmp(X19, X20); p.bhs(".done")

        # If inside <style>, scan directly until `</style` and parse CSS!
        p.ldr(X0, X22, LV_IN_STYLE)
        p.cbz(X0, ".chk_script")
        p.mov(X25, X19)                # css start
        p.label(".style_scan")
        p.add_imm(X1, X19, 7)
        p.cmp(X1, X20); p.bhi(".style_eof")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("<")); p.bne(".st_adv")
        p.ldrb(W1, X19, 1)
        p.cmp_imm(W1, ord("/")); p.bne(".st_adv")
        p.add_imm(X0, X19, 2); p.adr(X1, t_style); p.mov_imm(X2, 5)
        p.bl("memcasecmp")
        p.cbz(X0, ".style_found")
        p.label(".st_adv")
        p.add_imm(X19, X19, 1); p.b(".style_scan")
        p.label(".style_eof")
        p.mov(X19, X20)
        p.label(".style_found")
        p.mov(X0, X25); p.sub(X1, X19, X25)
        p.bl("css_parse_stylesheet")
        p.str(XZR, X22, LV_IN_STYLE)
        p.label(".skip_cs")
        p.cmp(X19, X20); p.bhs(".done")
        p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, ord(">")); p.bne(".skip_cs")
        p.b(".tok_loop")

        p.label(".chk_script")
        if has_js:
            # If inside inline <script>, scan until </script, execute via js_eval_script,
            # and recursively tokenize any HTML produced by document.write()!
            p.ldr(X0, X22, LV_IN_SCRIPT)
            p.cbz(X0, ".not_style")
            p.mov(X25, X19)            # script start
            p.label(".scr_scan")
            p.add_imm(X1, X19, 8)
            p.cmp(X1, X20); p.bhi(".scr_eof")
            p.ldrb(W0, X19, 0)
            p.cmp_imm(W0, ord("<")); p.bne(".scr_adv")
            p.ldrb(W1, X19, 1)
            p.cmp_imm(W1, ord("/")); p.bne(".scr_adv")
            p.add_imm(X0, X19, 2); p.adr(X1, t_script); p.mov_imm(X2, 6)
            p.bl("memcasecmp")
            p.cbz(X0, ".scr_found")
            p.label(".scr_adv")
            p.add_imm(X19, X19, 1); p.b(".scr_scan")
            p.label(".scr_eof")
            p.mov(X19, X20)
            p.label(".scr_found")
            p.str(XZR, X22, LV_IN_SCRIPT)
            p.mov(X0, X25); p.sub(X1, X19, X25)
            p.bl("js_eval_script")     # X0=out_ptr, X1=out_len
            p.cbz(X1, ".skip_cscr")
            p.add(X1, X0, X1)
            p.bl("_html_tokenize_range")
            p.label(".skip_cscr")
            p.cmp(X19, X20); p.bhs(".done")
            p.ldrb_post(W0, X19, 1)
            p.cmp_imm(W0, ord(">")); p.bne(".skip_cscr")
            p.b(".tok_loop")

        # Scan text up to next '<'
        p.label(".not_style")
        p.mov(X25, X19)
        p.label(".text_scan")
        p.cmp(X19, X20); p.bhs(".text_flush")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("<")); p.beq(".text_flush")
        p.add_imm(X19, X19, 1); p.b(".text_scan")

        p.label(".text_flush")
        p.cmp(X19, X25); p.beq(".parse_tag")
        p.mov(X0, X25); p.mov(X1, X19); p.bl("_lay_process_text")

        p.label(".parse_tag")
        p.cmp(X19, X20); p.bhs(".done")
        p.add_imm(X19, X19, 1)         # skip '<'
        p.cmp(X19, X20); p.bhs(".done")
        p.ldrb(W0, X19, 0)

        # Comment `<!-- ... -->` or DOCTYPE `<!...>` or `<?...>`
        p.cmp_imm(W0, ord("!")); p.beq(".bang_tag")
        p.cmp_imm(W0, ord("?")); p.beq(".skip_gt")
        p.b(".normal_tag")

        p.label(".bang_tag")
        p.add_imm(X1, X19, 3); p.cmp(X1, X20); p.bhs(".skip_gt")
        p.ldrb(W1, X19, 1); p.ldrb(W2, X19, 2)
        p.cmp_imm(W1, ord("-")); p.bne(".skip_gt")
        p.cmp_imm(W2, ord("-")); p.bne(".skip_gt")
        p.add_imm(X19, X19, 3)
        p.label(".cmt_end")
        p.add_imm(X1, X19, 2); p.cmp(X1, X20); p.bhs(".done")
        p.ldrb(W0, X19, 0); p.ldrb(W1, X19, 1); p.ldrb(W2, X19, 2)
        p.add_imm(X19, X19, 1)
        p.cmp_imm(W0, ord("-")); p.bne(".cmt_end")
        p.cmp_imm(W1, ord("-")); p.bne(".cmt_end")
        p.cmp_imm(W2, ord(">")); p.bne(".cmt_end")
        p.add_imm(X19, X19, 2)
        p.b(".tok_loop")

        p.label(".skip_gt")
        p.cmp(X19, X20); p.bhs(".done")
        p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, ord(">")); p.bne(".skip_gt")
        p.b(".tok_loop")

        p.label(".normal_tag")
        p.mov_imm(X26, 0)
        p.cmp_imm(W0, ord("/")); p.bne(".read_tname")
        p.mov_imm(X26, 1)
        p.add_imm(X19, X19, 1)

        p.label(".read_tname")
        p.mov_imm(X9, 0)
        p.label(".tn_loop")
        p.cmp(X19, X20); p.bhs(".tn_done")
        p.ldrb(W0, X19, 0)
        p.sub_imm(W1, W0, ord("A")); p.cmp_imm(W1, 25); p.bhi(".tn_lo")
        p.add_imm(W0, W0, 32); p.b(".tn_ok")
        p.label(".tn_lo")
        p.sub_imm(W1, W0, ord("a")); p.cmp_imm(W1, 25); p.bls(".tn_ok")
        p.sub_imm(W1, W0, ord("0")); p.cmp_imm(W1, 9);  p.bls(".tn_ok")
        p.cmp_imm(W0, ord("-")); p.bne(".tn_done")
        p.label(".tn_ok")
        p.cmp_imm(X9, 30); p.bhs(".tn_skip")
        p.strb_reg(W0, X21, X9)
        p.add_imm(X9, X9, 1)
        p.label(".tn_skip")
        p.add_imm(X19, X19, 1)
        p.b(".tn_loop")
        p.label(".tn_done")
        p.strb_reg(WZR, X21, X9)

        p.mov(X25, X19)
        p.mov_imm(W10, 0)
        p.label(".gt_scan")
        p.cmp(X19, X20); p.bhs(".gt_found")
        p.ldrb(W0, X19, 0)
        p.cbnz(W10, ".in_q")
        p.cmp_imm(W0, ord(">")); p.beq(".gt_found")
        p.cmp_imm(W0, ord('"')); p.beq(".set_q")
        p.cmp_imm(W0, ord("'")); p.bne(".gt_adv")
        p.label(".set_q")
        p.mov(W10, W0); p.b(".gt_adv")
        p.label(".in_q")
        p.cmp(W0, W10); p.bne(".gt_adv")
        p.mov_imm(W10, 0)
        p.label(".gt_adv")
        p.add_imm(X19, X19, 1); p.b(".gt_scan")

        p.label(".gt_found")
        p.mov(X11, X19)
        p.cmp(X19, X20); p.bhs(".dispatch_tag")
        p.add_imm(X19, X19, 1)

        p.label(".dispatch_tag")
        p.cbz(X9, ".tok_loop")
        p.cbz(X26, ".do_open")
        p.mov(X0, X21)
        p.bl("_lay_handle_close_tag")
        p.b(".tok_loop")

        p.label(".do_open")
        p.mov_imm(X3, 0)
        p.cmp(X11, X25); p.bls(".call_open")
        p.ldrb(W0, X11, -1)
        p.cmp_imm(W0, ord("/"))
        p.cset(X3, "eq")
        p.label(".call_open")
        p.mov(X0, X21); p.mov(X1, X25); p.mov(X2, X11)
        p.bl("_lay_handle_open_tag")
        p.b(".tok_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X25, X26])

    # ==================================================================
    # html_parse_and_layout()
    # Master layout entry point: resets state, tokenizes HTML+CSS+JS+IMG, resolves #anchor!
    # ==================================================================
    with p.func("html_parse_and_layout"):
        p.prologue([X19, X20, X21, X22, X23, X24])

        # Reset layout outputs
        p.str(XZR, STATE, ST_DRAW_CNT)
        p.str(XZR, STATE, ST_TEXT_POOL_POS)
        p.str(XZR, STATE, ST_LINK_CNT)
        p.str(XZR, STATE, ST_CSS_RULE_CNT)
        p.str(XZR, STATE, ST_TITLE_LEN)
        p.str(XZR, STATE, ST_SCROLL_Y)
        p.str(XZR, STATE, ST_IMG_POOL_POS)
        p.str(XZR, STATE, ST_INP_CNT)
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_INP_FOCUS)
        p.ldr(X0, STATE, ST_PTR_SCRATCH); p.mov_imm(X9, LAY_FORM_ACTION); p.strb_reg(WZR, X0, X9)
        p.ldr(X0, STATE, ST_PTR_TITLE)
        p.strb(WZR, X0, 0)
        p.mov_imm(X0, DEFAULT_DARK_BG)
        p.str(X0, STATE, ST_PAGE_BG)

        # Initialize LAY_VARS
        p.ldr(X21, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, LAY_VARS)
        p.add(X22, X21, X9)            # X22 = LV
        p.mov(X0, X22); p.mov_imm(X1, 0); p.mov_imm(X2, 256); p.bl("memset")

        p.mov_imm(X0, 28); p.str(X0, X22, LV_CUR_X)
        p.mov_imm(X0, 20); p.str(X0, X22, LV_CUR_Y)
        p.mov_imm(X0, -1); p.str(X0, X22, LV_HIDDEN_DEPTH)
        p.str(X0, X22, LV_LINE_CMD_IDX)
        p.mov_imm(X0, 1);  p.str(X0, X22, LV_AT_LINE_START)

        p.ldr(X23, STATE, ST_WIN_W)
        p.str(X23, X22, LV_VIEW_W)

        # Initialize root style frame (depth 0)
        p.mov_imm(X9, LAY_STACK_BASE)
        p.add(X24, X21, X9)
        p.mov(X0, X24); p.mov_imm(X1, 0); p.mov_imm(X2, SF_SIZE); p.bl("memset")
        p.mov_imm(W0, DEFAULT_DARK_FG); p.str(W0, X24, SF_COLOR)
        p.mov_imm(W0, COLOR_NONE);      p.str(W0, X24, SF_BG)
        p.mov_imm(W0, 8);               p.str(W0, X24, SF_CHARW)
        p.mov_imm(W0, 1);               p.str(W0, X24, SF_DISP)
        p.mov_imm(W0, 28);              p.str(W0, X24, SF_LEFT_X)
        p.sub_imm(W1, W23, 36);         p.str(W1, X24, SF_RIGHT_X)
        p.mov_imm(W0, -1); p.str(W0, X24, SF_BG_CMD); p.str(W0, X24, SF_BD_CMD)

        p.ldr(X19, STATE, ST_HTTP_BODY_PTR)
        p.ldr(X0, STATE, ST_HTTP_BODY_LEN)
        p.add(X20, X19, X0)

        p.ldr(X0, STATE, ST_CONTENT_TYPE)
        p.cmp_imm(X0, 1); p.bne(".do_html")
        p.mov_imm(W0, FLG_PRE); p.str(W0, X24, SF_FLAGS)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("_lay_process_text")
        p.b(".finalize")

        p.label(".do_html")
        p.mov(X0, X19); p.mov(X1, X20); p.bl("_html_tokenize_range")

        p.label(".finalize")
        p.mov_imm(X0, 24); p.bl("_lay_newline")
        p.ldr(X0, X22, LV_CUR_Y)
        p.str(X0, STATE, ST_DOC_HEIGHT)

        # Auto-scroll to #fragment anchor if present in BUF_URL!
        p.ldr(X9, STATE, ST_PTR_URL)
        p.label(".frag_scan")
        p.ldrb_post(W0, X9, 1)
        p.cbz(W0, ".done")
        p.cmp_imm(W0, ord("#")); p.bne(".frag_scan")
        p.ldrb(W0, X9, 0); p.cbz(W0, ".done")
        p.mov(X0, X9); p.bl("find_anchor_y")
        p.cmp_imm(X0, 0); p.blt(".done")
        # Clamp anchor y to [0 .. max_scroll] (scroll cleanly right to element top!)
        p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt")
        p.ldr(X1, STATE, ST_DOC_HEIGHT)
        p.ldr(X2, STATE, ST_WIN_H)
        p.sub_imm(X2, X2, CHROME_TOP_H + CHROME_BOT_H)
        p.sub(X1, X1, X2); p.cmp_imm(X1, 0); p.csel(X1, XZR, X1, "lt")
        p.cmp(X0, X1); p.csel(X0, X1, X0, "gt")
        p.str(X0, STATE, ST_SCROLL_Y)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # ==================================================================
    # dump_layout_summary(fd=X0)
    # Prints title, page bg, doc height, draw cmd count, links, and laid-out text lines!
    # ==================================================================
    s_dl_title = p.cstr("TITLE: ")
    s_dl_stats = p.cstr("\nSTATS: doc_h=")
    s_dl_cmds  = p.cstr(" cmds=")
    s_dl_links = p.cstr(" links=")
    s_dl_rules = p.cstr(" css_rules=")
    s_dl_nl    = p.cstr("\n")
    s_dl_link  = p.cstr("LINK[")
    s_dl_rbr   = p.cstr("] ")
    s_dl_at    = p.cstr(" @(")
    s_dl_cm    = p.cstr(",")
    s_dl_cl    = p.cstr(") -> ")
    s_dl_txt   = p.cstr("TEXT @(")
    s_dl_tmid  = p.cstr(") cw=")
    s_dl_tcol  = p.cstr(": ")

    with p.func("dump_layout_summary"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)

        p.mov(X0, X19); p.adr(X1, s_dl_title); p.bl("write_cstr")
        p.mov(X0, X19); p.ldr(X1, STATE, ST_PTR_TITLE); p.bl("write_cstr")
        p.mov(X0, X19); p.adr(X1, s_dl_stats); p.bl("write_cstr")
        p.mov(X0, X19); p.ldr(X1, STATE, ST_DOC_HEIGHT); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_cmds);  p.bl("write_cstr")
        p.mov(X0, X19); p.ldr(X1, STATE, ST_DRAW_CNT); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_links); p.bl("write_cstr")
        p.mov(X0, X19); p.ldr(X1, STATE, ST_LINK_CNT); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_rules); p.bl("write_cstr")
        p.mov(X0, X19); p.ldr(X1, STATE, ST_CSS_RULE_CNT); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_nl);    p.bl("write_cstr")

        # Dump TEXT commands
        p.ldr(X20, STATE, ST_PTR_DRAW_CMDS)
        p.ldr(X21, STATE, ST_DRAW_CNT)
        p.mov_imm(X22, 0)
        p.label(".cloop")
        p.cmp(X22, X21); p.bhs(".dump_links")
        p.add(X9, X20, X22, "lsl", 6)
        p.ldr(W0, X9, CMD_OFF_TYPE)
        p.cmp_imm(W0, CMD_TEXT); p.bne(".cnext")
        p.mov(X0, X19); p.adr(X1, s_dl_txt); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 6)
        p.mov(X0, X19); p.ldrsw(X1, X9, CMD_OFF_X); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_cm); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 6)
        p.mov(X0, X19); p.ldrsw(X1, X9, CMD_OFF_Y); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_tmid); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 6)
        p.mov(X0, X19); p.ldr(W1, X9, CMD_OFF_CHARW); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_tcol); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 6)
        p.mov(X0, X19); p.ldr(X1, X9, CMD_OFF_PTR); p.ldr(W2, X9, CMD_OFF_LEN); p.bl("write_all")
        p.mov(X0, X19); p.adr(X1, s_dl_nl); p.bl("write_cstr")
        p.label(".cnext")
        p.add_imm(X22, X22, 1); p.b(".cloop")

        # Dump links
        p.label(".dump_links")
        p.ldr(X20, STATE, ST_PTR_LINKS)
        p.ldr(X21, STATE, ST_LINK_CNT)
        p.mov_imm(X22, 0)
        p.label(".lloop")
        p.cmp(X22, X21); p.bhs(".done")
        p.mov(X0, X19); p.adr(X1, s_dl_link); p.bl("write_cstr")
        p.mov(X0, X19); p.mov(X1, X22); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_rbr); p.bl("write_cstr")
        p.mov(X0, X19); p.adr(X1, s_dl_at); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 8)
        p.mov(X0, X19); p.ldrsw(X1, X9, LINK_OFF_X); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_cm); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 8)
        p.mov(X0, X19); p.ldrsw(X1, X9, LINK_OFF_Y); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_cm); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 8)
        p.mov(X0, X19); p.ldrsw(X1, X9, LINK_OFF_W); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_cm); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 8)
        p.mov(X0, X19); p.ldrsw(X1, X9, LINK_OFF_H); p.bl("write_u64")
        p.mov(X0, X19); p.adr(X1, s_dl_cl); p.bl("write_cstr")
        p.add(X9, X20, X22, "lsl", 8)
        p.mov(X0, X19); p.add_imm(X1, X9, LINK_OFF_HREF); p.bl("write_cstr")
        p.mov(X0, X19); p.adr(X1, s_dl_nl); p.bl("write_cstr")
        p.add_imm(X22, X22, 1); p.b(".lloop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22])
