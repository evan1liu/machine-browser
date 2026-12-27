"""Stage 4: Pure AArch64 machine-code Raw X11 Binary Wire Protocol GUI + Event Loop.

ZERO Xlib, ZERO XCB, ZERO GTK, ZERO SDL!
Speaks the raw X11R6 binary wire protocol directly over Unix domain socket
`/tmp/.X11-unix/X<N>` using raw Linux syscalls (`socket(AF_UNIX)`, `connect`,
`openat` on `$XAUTHORITY`, `write`, `read`), implementing:
  - X11 Connection Setup with MIT-MAGIC-COOKIE-1 auth
  - CreateWindow, ChangeProperty(WM_NAME), CreateGC, MapWindow
  - Striped PutImage (ZPixmap 24-bit / 32bpp LSBFirst) directly from BUF_FB
  - Interactive event loop: Expose, ConfigureNotify, MotionNotify (link hover!),
    ButtonPress (mouse wheel scroll, clickable hyperlinks, Back/Fwd/Reload/URL-bar/GO/Home),
    KeyPress (Up/Down/PgUp/PgDn/Home/End/j/k/r/q/Esc + full ASCII URL bar editing!).
"""

from __future__ import annotations
import zlib
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .font8x16 import build_x11_keymaps
from .syscalls import (
    SYS_openat, SYS_close, SYS_read, SYS_socket, SYS_connect,
    AT_FDCWD, O_RDONLY, AF_UNIX, SOCK_STREAM,
)
from .state import (
    ST_WIN_W, ST_WIN_H, ST_DOC_HEIGHT, ST_SCROLL_Y, ST_LINK_CNT,
    ST_HOVER_LINK, ST_URL_EDITING, ST_URL_EDIT_LEN, ST_HIST_CNT, ST_HIST_POS,
    ST_FIND_MODE, ST_FIND_LEN, ST_FIND_MATCHES, ST_FIND_CUR, FIND_Q_OFF,
    ST_INP_CNT, ST_INP_FOCUS, FORM_INP_OFF,
    INP_OFF_X, INP_OFF_Y, INP_OFF_W, INP_OFF_H, INP_OFF_VLEN, INP_OFF_SUBMIT,
    INP_OFF_NAME, INP_OFF_ACTION, INP_OFF_VAL,
    ST_HTTP_STATUS, ST_HTTP_BODY_PTR, ST_HTTP_BODY_LEN, ST_CONTENT_TYPE,
    ST_URL_SCHEME, ST_IS_HTTPS, ST_HTTP_GZIP, ST_LOAD_MS, ST_DRAW_CNT, ST_POST_PTR, ST_POST_LEN,
    ST_X11_FD, ST_X11_RID_BASE, ST_X11_RID_MASK, ST_X11_ROOT_WIN,
    ST_X11_ROOT_VIS, ST_X11_WIN_ID, ST_X11_GC_ID, ST_X11_DEPTH, ST_X11_RUNNING,
    ST_PTR_URL, ST_PTR_HOST, ST_PTR_URL_INPUT, ST_PTR_STATUS, ST_PTR_SCRATCH, ST_PTR_HISTORY,
    ST_PTR_LINKS, ST_PTR_DRAW_CMDS, ST_PTR_FB, ST_PTR_HTTP_BODY,
    CAP_HISTORY, HIST_ENTRY_SIZE, CHROME_TOP_H, CHROME_BOT_H,
)
from .mod_html import (
    LINK_OFF_X, LINK_OFF_Y, LINK_OFF_W, LINK_OFF_H, LINK_OFF_HREF,
    CMD_TEXT, CMD_OFF_TYPE, CMD_OFF_Y, CMD_OFF_PTR, CMD_OFF_LEN,
)


def emit_x11(p: Program) -> None:
    """Emit raw X11 wire protocol client, navigation/history manager, and GUI event loop."""

    km_norm, km_shift = build_x11_keymaps()
    lbl_km_norm  = p.rodata(km_norm, align=8, name="x11_keymap_normal", dedup=False)
    lbl_km_shift = p.rodata(km_shift, align=8, name="x11_keymap_shift", dedup=False)

    s_env_disp    = p.cstr("DISPLAY")
    s_env_xauth   = p.cstr("XAUTHORITY")
    s_def_xauth   = p.cstr("/home/ubuntu/.Xauthority-99")
    s_x11_sockpfx = p.cstr("/tmp/.X11-unix/X")
    s_mit_cookie  = p.cstr("MIT-MAGIC-COOKIE-1")
    s_win_title   = p.cstr("AArch64 Pure Machine-Code Web Browser")
    s_home_url    = p.cstr("about:home")
    _home_html_raw = (
        "<!doctype html><html><head><title>AArch64 Machine-Code Browser Home</title>"
        "<style>"
        ".hero{background:#1e293b;border:2px solid #38bdf8;padding:18px;margin:12px;width:1180px}"
        ".row{display:flex;margin:12px;width:1180px}"
        ".col{background:#172554;border:1px solid #3b82f6;padding:14px;width:378px}"
        ".js{background:#064e3b;border:2px solid #34d399;padding:14px;margin:12px;width:1180px}"
        "h1{color:#38bdf8;font-size:32px}h2{color:#a78bfa;font-size:20px}"
        "</style></head><body>"
        "<div class='hero'>"
        "<h1>AArch64 Pure Machine-Code Web Browser</h1>"
        "<p>Standalone static ELF64 from raw 32-bit ARMv8-A machine code — ZERO libc, OpenSSL, libjpeg/png/zlib, or Xlib/GTK/SDL!</p>"
        "<form action='https://en.wikipedia.org/w/index.php'>"
        "<input type='text' name='search' placeholder='Search Wikipedia live (TLS 1.3)...'>"
        "<input type='submit' value='Search'>"
        "</form>"
        "</div>"
        "<div class='row'>"
        "<div class='col'><h2>Live HTTPS (TLS 1.3)</h2><ul>"
        "<li><a href='https://news.ycombinator.com'>Hacker News</a></li>"
        "<li><a href='https://en.wikipedia.org/wiki/AArch64#bodyContent'>Wikipedia: AArch64</a></li>"
        "<li><a href='https://lite.cnn.com'>CNN Lite News</a></li>"
        "<li><a href='https://lite.duckduckgo.com/lite/'>DuckDuckGo Search (POST)</a></li>"
        "<li><a href='https://text.npr.org'>NPR Text News</a></li>"
        "<li><a href='https://lobste.rs'>Lobsters Tech</a></li>"
        "<li><a href='https://example.com'>Example Domain</a></li>"
        "</ul></div>"
        "<div class='col'><h2>Classic Web &amp; HTTP</h2><ul>"
        "<li><a href='http://info.cern.ch/'>CERN First Website</a></li>"
        "<li><a href='http://info.cern.ch/hypertext/WWW/TheProject.html'>1991 WWW Project</a></li>"
        "<li><a href='https://www.gnu.org'>GNU Project (JPEG+PNG)</a></li>"
        "<li><a href='http://example.com'>HTTP Example</a></li>"
        "</ul></div>"
        "<div class='col'><h2>Engine Controls</h2><ul>"
        "<li><b>Click</b> any blue link or TLS badge</li>"
        "<li><b>Arrows / Wheel</b> scroll</li>"
        "<li><b>l / Ctrl+L</b> URL bar (<b>Ctrl+U</b> clear)</li>"
        "<li><b>/ / Ctrl+F / n</b> find in page</li>"
        "<li><b>u</b> view HTML source · <b>c</b> TLS cert</li>"
        "<li><b>&lt; / &gt; / R</b> history &amp; reload</li>"
        "<li><b>q</b> exit cleanly</li>"
        "</ul></div>"
        "</div>"
        "<div class='js'><h2>Live Pure AArch64 JavaScript VM</h2>"
        "<script>"
        "function fact(n){if(n<=1){return 1;}return n*fact(n-1);}"
        "var s=0; for(var i=1;i<=64;i++){s+=i;}"
        "document.write('<p>Pure ARMv8-A JS runtime active! Recursive <code>fact(6) = '+fact(6)+'</code> | Loop <code>Sum(1..64) = '+s+'</code> | TLS 1.3 + X.509 + GZIP + JPEG/PNG/BMP + Tables + Flexbox + X11 wire protocol all running natively in &lt;64 KB.</p>');"
        "</script></div>"
        "</body></html>"
    ).encode("utf-8")
    _comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    home_html_z = _comp.compress(_home_html_raw) + _comp.flush()
    lbl_home_z  = p.rodata(home_html_z, align=4, name="about_home_deflate", dedup=False)
    s_cert_hdr    = p.cstr("<style>h1{color:#34d399}</style><h1>TLS 1.3 &amp; X.509 Certificate Inspector</h1><pre>")
    s_cert_ftr    = p.cstr("</pre><p>Press <b>r</b> to return.</p>")
    s_err_html_1  = p.cstr(
        "<!doctype html><html><head><title>Connection Error</title>"
        "<style>.box{background:#1e293b;border:2px solid #ef4444;padding:20px;margin:24px;width:700px}"
        "h1{color:#f87171}code{color:#38bdf8}</style></head><body><div class='box'>"
        "<h1>Failed to Load Page</h1><p>Could not fetch <code>"
    )
    s_err_html_2  = p.cstr(
        "</code></p><p>Check the URL or try clicking <a href='http://example.com'>http://example.com</a> "
        "or <a href='http://info.cern.ch/'>http://info.cern.ch/</a>.</p></div></body></html>"
    )

    # ==================================================================
    # navigate_to(url=X0, push_history=X1)
    # Fetches URL, lays out HTML+CSS, renders framebuffer (and shows clean error page on failure).
    # ==================================================================
    with p.func("navigate_to"):
        p.prologue([X19, X20, X21])
        p.mov(X19, X0)                 # url ptr
        p.mov(X20, X1)                 # push_history flag

        # Copy target url into temp BUF_SCRATCH + 0xE000 so it survives BUF_URL aliasing
        p.ldr(X21, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, 0xE000)
        p.add(X21, X21, X9)
        p.mov(X0, X21); p.mov(X1, X19); p.bl("strcpy_end")

        # Push onto history stack if requested
        p.cbz(X20, ".do_fetch")
        p.ldr(X9, STATE, ST_HIST_POS)
        p.add_imm(X9, X9, 1)
        p.cmp_imm(X9, CAP_HISTORY); p.blo(".h_ok")
        p.mov_imm(X9, CAP_HISTORY - 1)
        p.label(".h_ok")
        p.str(X9, STATE, ST_HIST_POS)
        p.add_imm(X10, X9, 1)
        p.str(X10, STATE, ST_HIST_CNT)
        p.ldr(X0, STATE, ST_PTR_HISTORY)
        p.add(X0, X0, X9, "lsl", 11)   # * 2048
        p.mov(X1, X21)
        p.bl("strcpy_end")

        p.label(".do_fetch")
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_HOVER_LINK)
        p.str(XZR, STATE, ST_URL_EDITING)
        p.str(XZR, STATE, ST_FIND_MODE)
        p.str(XZR, STATE, ST_FIND_LEN)
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_INP_FOCUS)

        # Built-in `about:home` interactive start page (inflated live by pure AArch64 deflate_inflate!)
        p.mov(X0, X21); p.adr(X1, s_home_url); p.bl("strcmp")
        p.cbnz(X0, ".net_go")
        p.ldr(X0, STATE, ST_PTR_URL); p.adr(X1, s_home_url); p.bl("strcpy_end")
        p.mov_imm(X0, 2); p.str(X0, STATE, ST_URL_SCHEME)
        p.str(XZR, STATE, ST_IS_HTTPS)
        p.str(XZR, STATE, ST_HTTP_GZIP)
        p.ldr(X20, STATE, ST_PTR_HTTP_BODY)
        p.adr(X0, lbl_home_z); p.mov_imm(X1, len(home_html_z))
        p.mov(X2, X20); p.mov_imm(X3, 8192); p.bl("deflate_inflate")
        p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt")
        p.strb_reg(WZR, X20, X0)
        p.str(X20, STATE, ST_HTTP_BODY_PTR)
        p.str(X0, STATE, ST_HTTP_BODY_LEN)
        p.str(XZR, STATE, ST_CONTENT_TYPE)
        p.mov_imm(X0, 200); p.str(X0, STATE, ST_HTTP_STATUS)
        p.str(XZR, STATE, ST_LOAD_MS)
        p.b(".do_layout")

        p.label(".net_go")
        p.mov(X0, X21)
        p.bl("http_fetch")
        p.cmp_imm(X0, 0)
        p.bge(".do_layout")

        # Populate built-in dark-mode error page HTML into BUF_HTTP_BODY
        p.ldr(X20, STATE, ST_PTR_HTTP_BODY)
        p.mov(X0, X20); p.adr(X1, s_err_html_1); p.bl("strcpy_end")
        p.mov(X1, X21); p.bl("strcpy_end")
        p.adr(X1, s_err_html_2); p.bl("strcpy_end")
        p.sub(X1, X0, X20)
        p.str(X20, STATE, ST_HTTP_BODY_PTR)
        p.str(X1, STATE, ST_HTTP_BODY_LEN)
        p.str(XZR, STATE, ST_CONTENT_TYPE)
        p.str(XZR, STATE, ST_HTTP_STATUS)

        p.label(".do_layout")
        p.bl("html_parse_and_layout")
        p.bl("render_frame")
        p.epilogue([X19, X20, X21])

    # ==================================================================
    # _x11_hit_test_link(mx=X0, my=X1) -> X0: link_idx (0..N-1) or -1
    # ==================================================================
    with p.func("_x11_hit_test_link"):
        # Check if my is in viewport [CHROME_TOP_H .. win_h - CHROME_BOT_H)
        p.cmp_imm(X1, CHROME_TOP_H); p.blt(".none")
        p.ldr(X2, STATE, ST_WIN_H)
        p.sub_imm(X2, X2, CHROME_BOT_H)
        p.cmp(X1, X2); p.bge(".none")

        # doc_y = my - CHROME_TOP_H + scroll_y
        p.sub_imm(X1, X1, CHROME_TOP_H)
        p.ldr(X3, STATE, ST_SCROLL_Y)
        p.add(X1, X1, X3)

        p.ldr(X4, STATE, ST_PTR_LINKS)
        p.ldr(X5, STATE, ST_LINK_CNT)
        p.mov_imm(X6, 0)
        p.label(".loop")
        p.cmp(X6, X5); p.bhs(".none")
        p.add(X7, X4, X6, "lsl", 8)
        p.ldrsw(X9, X7, LINK_OFF_X)
        p.cmp(X0, X9); p.blt(".next")
        p.ldrsw(X10, X7, LINK_OFF_W)
        p.add(X9, X9, X10)
        p.cmp(X0, X9); p.bge(".next")
        p.ldrsw(X9, X7, LINK_OFF_Y)
        p.cmp(X1, X9); p.blt(".next")
        p.ldrsw(X10, X7, LINK_OFF_H)
        p.add(X9, X9, X10)
        p.cmp(X1, X9); p.bge(".next")
        p.mov(X0, X6)
        p.ret()
        p.label(".next")
        p.add_imm(X6, X6, 1)
        p.b(".loop")
        p.label(".none")
        p.mov_imm(X0, -1)
        p.ret()

    # ==================================================================
    # _x11_find_jump(target_idx=X0): Counts all CMD_TEXT matches for Find query,
    # updates ST_FIND_MATCHES & ST_FIND_CUR, and scrolls smoothly to match `target_idx`!
    # ==================================================================
    with p.func("_x11_find_jump"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25])
        p.mov(X19, X0)                 # target match index
        p.ldr(X20, STATE, ST_FIND_LEN)
        p.str(XZR, STATE, ST_FIND_MATCHES)
        p.str(XZR, STATE, ST_FIND_CUR)
        p.cbz(X20, ".done")

        p.ldr(X21, STATE, ST_PTR_DRAW_CMDS)
        p.ldr(X22, STATE, ST_DRAW_CNT)
        p.mov_imm(X23, 0)              # cmd idx
        p.mov_imm(X24, 0)              # match count
        p.mov_imm(X25, -1)             # target_y (-1 if not found yet)

        p.label(".loop")
        p.cmp(X23, X22); p.bhs(".finish")
        p.add(X9, X21, X23, "lsl", 6)
        p.ldr(W0, X9, CMD_OFF_TYPE)
        p.cmp_imm(W0, CMD_TEXT); p.bne(".next")
        p.ldr(X0, X9, CMD_OFF_PTR)
        p.ldr(W1, X9, CMD_OFF_LEN)
        p.ldr(X2, STATE, ST_PTR_STATUS); p.add_imm(X2, X2, FIND_Q_OFF)
        p.mov(X3, X20)
        p.bl("find_substr_ci")
        p.cmp_imm(X0, 0); p.blt(".next")
        # Match found! If this is target_idx (or first match fallback), record doc_y!
        p.add(X9, X21, X23, "lsl", 6)
        p.ldrsw(X10, X9, CMD_OFF_Y)
        p.cmp(X24, X19); p.beq(".rec_y")
        p.cmp_imm(X25, 0); p.bge(".inc_cnt")
        p.label(".rec_y")
        p.mov(X25, X10)
        p.label(".inc_cnt")
        p.add_imm(X24, X24, 1)
        p.label(".next")
        p.add_imm(X23, X23, 1); p.b(".loop")

        p.label(".finish")
        p.str(X24, STATE, ST_FIND_MATCHES)
        p.cbz(X24, ".done")
        # Clamp target_idx to 0..matches-1
        p.cmp(X19, X24); p.csel(X19, XZR, X19, "hs")
        p.str(X19, STATE, ST_FIND_CUR)
        p.cmp_imm(X25, 0); p.blt(".done")
        # Scroll so match sits nicely ~120px below top chrome!
        p.sub_imm(X0, X25, 120)
        p.ldr(X1, STATE, ST_SCROLL_Y)
        p.sub(X0, X0, X1)
        p.bl("_x11_scroll_by")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25])

    # ==================================================================
    # _x11_scroll_by(delta=X0) -> updates ST_SCROLL_Y clamped to [0 .. max_scroll], re-renders & presents
    # ==================================================================
    with p.func("_x11_scroll_by"):
        p.prologue([X19])
        p.ldr(X1, STATE, ST_SCROLL_Y)
        p.add(X1, X1, X0)
        p.cmp_imm(X1, 0); p.csel(X1, XZR, X1, "lt")
        p.ldr(X2, STATE, ST_DOC_HEIGHT)
        p.ldr(X3, STATE, ST_WIN_H)
        p.sub_imm(X3, X3, CHROME_TOP_H + CHROME_BOT_H)
        p.sub(X2, X2, X3)              # max_scroll = doc_h - view_h
        p.cmp_imm(X2, 0); p.csel(X2, XZR, X2, "lt")
        p.cmp(X1, X2); p.csel(X1, X2, X1, "gt")
        p.ldr(X4, STATE, ST_SCROLL_Y)
        p.cmp(X1, X4); p.beq(".done")
        p.str(X1, STATE, ST_SCROLL_Y)
        p.bl("render_frame")
        p.bl("x11_present")
        p.label(".done")
        p.epilogue([X19])

    # ==================================================================
    # x11_present()
    # Sends BUF_FB to X11 window via striped raw PutImage (opcode 72) requests!
    # ==================================================================
    with p.func("x11_present"):
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=32)
        p.ldr(X19, STATE, ST_X11_FD)
        p.cmp_imm(X19, 0); p.blt(".done")
        p.ldr(X20, STATE, ST_WIN_W)
        p.ldr(X21, STATE, ST_WIN_H)
        p.ldr(X22, STATE, ST_PTR_FB)
        p.mov_imm(X23, 0)              # cur_y

        p.label(".strip_loop")
        p.cmp(X23, X21); p.bhs(".done")
        # strip_h = min(32, win_h - cur_y)
        p.sub(X24, X21, X23)
        p.cmp_imm(X24, 32); p.mov_imm(X0, 32); p.csel(X24, X0, X24, "hi")

        # strip_bytes = win_w * strip_h * 4; req_words = 6 + strip_bytes / 4
        p.mul(X9, X20, X24)            # pixels = strip_bytes / 4
        p.add_imm(X10, X9, 6)          # req_len in 4-byte words
        p.lsl_imm(X9, X9, 2)           # strip_bytes

        # Build 24-byte PutImage header on [SP+0..23]
        p.mov_imm(W0, 72); p.strb(W0, SP, 0)   # opcode = PutImage (72)
        p.mov_imm(W0, 2);  p.strb(W0, SP, 1)   # format = ZPixmap (2)
        p.strh(W10, SP, 2)                     # request length (u16)
        p.ldr(W0, STATE, ST_X11_WIN_ID); p.str(W0, SP, 4)
        p.ldr(W0, STATE, ST_X11_GC_ID);  p.str(W0, SP, 8)
        p.strh(W20, SP, 12)                    # width
        p.strh(W24, SP, 14)                    # height
        p.strh(WZR, SP, 16)                    # dst_x = 0
        p.strh(W23, SP, 18)                    # dst_y = cur_y
        p.strb(WZR, SP, 20)                    # left_pad = 0
        p.ldr(W0, STATE, ST_X11_DEPTH); p.strb(W0, SP, 21)  # depth = 24
        p.strh(WZR, SP, 22)                    # pad = 0

        # Send 24-byte header + pixel strip bytes
        p.str(X9, SP, 24)
        p.mov(X0, X19); p.mov(X1, SP); p.mov_imm(X2, 24); p.bl("write_all")
        p.cmp_imm(X0, 0); p.blt(".done")
        p.mul(X1, X23, X20)
        p.add(X1, X22, X1, "lsl", 2)   # fb + cur_y * win_w * 4
        p.mov(X0, X19); p.ldr(X2, SP, 24); p.bl("write_all")
        p.cmp_imm(X0, 0); p.blt(".done")

        p.add(X23, X23, X24)
        p.b(".strip_loop")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=32)

    # ==================================================================
    # x11_connect_and_open() -> X0: 0 on success, <0 on error
    # Parses $DISPLAY & $XAUTHORITY, connects Unix socket, sends X11 Setup,
    # parses root window/visual/depth, creates window & GC, sets WM_NAME, maps window!
    # ==================================================================
    with p.func("x11_connect_and_open"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=160)
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_X11_FD)

        # 1. Determine display number from $DISPLAY (e.g. ":99" -> 99, default 99)
        p.adr(X0, s_env_disp); p.bl("getenv_val")
        p.mov_imm(X19, 99)             # default display 99
        p.cbz(X0, ".disp_ready")
        # Find ':'
        p.mov(X1, X0)
        p.label(".find_col")
        p.ldrb(W2, X1, 0)
        p.cbz(W2, ".disp_ready")
        p.cmp_imm(W2, ord(":")); p.beq(".got_col")
        p.add_imm(X1, X1, 1); p.b(".find_col")
        p.label(".got_col")
        p.add_imm(X0, X1, 1); p.mov_imm(X1, 0); p.bl("atoi_u64")
        p.cbz(X1, ".disp_ready")
        p.mov(X19, X0)

        p.label(".disp_ready")
        # Build sockaddr_un at [SP+0..111]: sun_family=1, sun_path="/tmp/.X11-unix/X<N>"
        p.mov(X0, SP); p.mov_imm(X1, 0); p.mov_imm(X2, 112); p.bl("memset")
        p.mov_imm(W0, AF_UNIX); p.strh(W0, SP, 0)
        p.add_imm(X0, SP, 2); p.adr(X1, s_x11_sockpfx); p.bl("strcpy_end")
        p.mov(X1, X19); p.bl("itoa_u64")

        # socket(AF_UNIX, SOCK_STREAM, 0)
        p.mov_imm(X0, AF_UNIX); p.mov_imm(X1, SOCK_STREAM); p.mov_imm(X2, 0)
        p.syscall(SYS_socket)
        p.cmp_imm(X0, 0); p.blt(".err")
        p.mov(X20, X0)                 # X20 = x11_fd

        # connect(fd, &sockaddr_un, 2 + strlen(sun_path) + 1)
        p.add_imm(X0, SP, 2); p.bl("strlen")
        p.add_imm(X2, X0, 3)
        p.mov(X0, X20); p.mov(X1, SP); p.syscall(SYS_connect)
        p.cmp_imm(X0, 0); p.blt(".err_close")

        # 2. Read MIT-MAGIC-COOKIE-1 from $XAUTHORITY (or /home/ubuntu/.Xauthority-99)
        p.mov_imm(X21, 0)              # cookie_len (0 if none)
        p.adr(X0, s_env_xauth); p.bl("getenv_val")
        p.cbnz(X0, ".open_xauth")
        p.adr(X0, s_def_xauth)
        p.label(".open_xauth")
        p.mov(X1, X0); p.mov_imm(X0, AT_FDCWD); p.mov_imm(X2, O_RDONLY); p.mov_imm(X3, 0)
        p.syscall(SYS_openat)
        p.cmp_imm(X0, 0); p.blt(".send_setup")
        p.mov(X22, X0)                 # xauth fd
        p.ldr(X23, STATE, ST_PTR_SCRATCH)
        p.mov(X0, X22); p.mov(X1, X23); p.mov_imm(X2, 4096); p.syscall(SYS_read)
        p.mov(X24, X0)                 # bytes read
        p.mov(X0, X22); p.syscall(SYS_close)
        p.cmp_imm(X24, 12); p.blt(".send_setup")

        # Parse .Xauthority records at X23 .. X23+X24
        p.add(X25, X23, X24)           # end
        p.label(".xa_loop")
        p.add_imm(X0, X23, 10); p.cmp(X0, X25); p.bhi(".send_setup")
        # Skip family(2), addr(2+len), number(2+len)
        p.add_imm(X23, X23, 2)         # skip family
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1); p.orr(W0, W1, W0, "lsl", 8)
        p.add_imm(X23, X23, 2); p.add(X23, X23, X0)   # skip addr
        p.add_imm(X0, X23, 2); p.cmp(X0, X25); p.bhi(".send_setup")
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1); p.orr(W0, W1, W0, "lsl", 8)
        p.add_imm(X23, X23, 2); p.add(X23, X23, X0)   # skip number
        p.add_imm(X0, X23, 2); p.cmp(X0, X25); p.bhi(".send_setup")
        # name_len + name
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1); p.orr(W9, W1, W0, "lsl", 8)
        p.add_imm(X23, X23, 2)
        p.mov(X10, X23)                # name ptr
        p.add(X23, X23, X9)
        p.add_imm(X0, X23, 2); p.cmp(X0, X25); p.bhi(".send_setup")
        # data_len + data
        p.ldrb(W0, X23, 0); p.ldrb(W1, X23, 1); p.orr(W11, W1, W0, "lsl", 8)
        p.add_imm(X23, X23, 2)
        p.mov(X12, X23)                # data ptr
        p.add(X23, X23, X11)
        p.cmp(X23, X25); p.bhi(".send_setup")

        # Match name == "MIT-MAGIC-COOKIE-1" (18 bytes) and data_len == 16
        p.cmp_imm(X9, 18); p.bne(".xa_loop")
        p.cmp_imm(X11, 16); p.bne(".xa_loop")
        p.str(X12, SP, 120)
        p.mov(X0, X10); p.adr(X1, s_mit_cookie); p.mov_imm(X2, 18); p.bl("memcmp")
        p.cbnz(X0, ".xa_loop")
        # Copy 16-byte cookie to [SP+128..143]!
        p.add_imm(X0, SP, 128); p.ldr(X1, SP, 120); p.mov_imm(X2, 16); p.bl("memcpy")
        p.mov_imm(X21, 16)

        # 3. Send X11 Connection Setup Request
        p.label(".send_setup")
        p.ldr(X23, STATE, ST_PTR_SCRATCH)
        p.mov(X0, X23); p.mov_imm(X1, 0); p.mov_imm(X2, 64); p.bl("memset")
        p.mov_imm(W0, ord("l")); p.strb(W0, X23, 0)  # LSBFirst
        p.mov_imm(W0, 11);       p.strh(W0, X23, 2)  # major 11
        p.strh(WZR, X23, 4)                          # minor 0
        p.cbz(X21, ".setup_noauth")
        p.mov_imm(W0, 18); p.strh(W0, X23, 6)        # auth_name_len = 18
        p.mov_imm(W0, 16); p.strh(W0, X23, 8)        # auth_data_len = 16
        p.add_imm(X0, X23, 12); p.adr(X1, s_mit_cookie); p.mov_imm(X2, 18); p.bl("memcpy")
        p.add_imm(X0, X23, 32); p.add_imm(X1, SP, 128); p.mov_imm(X2, 16); p.bl("memcpy")
        p.mov_imm(X2, 48)
        p.b(".setup_send")
        p.label(".setup_noauth")
        p.mov_imm(X2, 12)
        p.label(".setup_send")
        p.mov(X0, X20); p.mov(X1, X23); p.bl("write_all")
        p.cmp_imm(X0, 0); p.blt(".err_close")

        # 4. Read 8-byte Setup Reply Header
        p.mov(X0, X20); p.mov(X1, X23); p.mov_imm(X2, 8); p.bl("read_exact")
        p.cbnz(X0, ".err_close")
        p.ldrb(W0, X23, 0)
        p.cmp_imm(W0, 1); p.bne(".err_close")        # status must be 1 (Success)!
        p.ldrh(W24, X23, 6)                          # additional words
        p.lsl_imm(X24, X24, 2)                       # additional bytes
        p.cmp_imm(X24, 0x8000); p.bhi(".err_close")
        p.mov(X0, X20); p.mov(X1, X23); p.mov(X2, X24); p.bl("read_exact")
        p.cbnz(X0, ".err_close")

        # Extract resource_id_base (+4), resource_id_mask (+8), vendor_len (+16), num_formats (+21)
        p.ldr(W0, X23, 4);  p.str(X0, STATE, ST_X11_RID_BASE)
        p.ldr(W1, X23, 8);  p.str(X1, STATE, ST_X11_RID_MASK)
        p.ldrh(W2, X23, 16)            # vendor_len
        p.add_imm(X2, X2, 3); p.and_imm(X2, X2, ~3 & 0xFFFFFFFF)  # pad4(vendor_len)
        p.ldrb(W3, X23, 21)            # num_pixmap_formats
        # SCREEN 0 starts at X23 + 32 + pad4(vendor_len) + num_formats * 8
        p.add_imm(X4, X23, 32)
        p.add(X4, X4, X2)
        p.add(X4, X4, X3, "lsl", 3)

        p.ldr(W5, X4, 0);  p.str(X5, STATE, ST_X11_ROOT_WIN)
        p.ldr(W6, X4, 32); p.str(X6, STATE, ST_X11_ROOT_VIS)
        p.ldrb(W7, X4, 38); p.str(X7, STATE, ST_X11_DEPTH)

        # Allocate Window ID = rid_base + 1, GC ID = rid_base + 2
        p.ldr(X0, STATE, ST_X11_RID_BASE)
        p.add_imm(X1, X0, 1); p.str(X1, STATE, ST_X11_WIN_ID)
        p.add_imm(X2, X0, 2); p.str(X2, STATE, ST_X11_GC_ID)
        p.str(X20, STATE, ST_X11_FD)

        # 5. Send CreateWindow (opcode 1, 40 bytes = 10 words)
        p.mov(X0, X23); p.mov_imm(X1, 0); p.mov_imm(X2, 128); p.bl("memset")
        p.mov_imm(W0, 1);  p.strb(W0, X23, 0)         # CreateWindow
        p.ldr(W0, STATE, ST_X11_DEPTH); p.strb(W0, X23, 1)
        p.mov_imm(W0, 10); p.strh(W0, X23, 2)         # 10 words = 40 bytes
        p.ldr(W0, STATE, ST_X11_WIN_ID);   p.str(W0, X23, 4)
        p.ldr(W0, STATE, ST_X11_ROOT_WIN); p.str(W0, X23, 8)
        p.mov_imm(W0, 40); p.strh(W0, X23, 12)        # x = 40
        p.mov_imm(W0, 20); p.strh(W0, X23, 14)        # y = 20
        p.ldr(W0, STATE, ST_WIN_W); p.strh(W0, X23, 16)
        p.ldr(W0, STATE, ST_WIN_H); p.strh(W0, X23, 18)
        p.strh(WZR, X23, 20)                          # border_w = 0
        p.mov_imm(W0, 1); p.strh(W0, X23, 22)         # InputOutput = 1
        p.ldr(W0, STATE, ST_X11_ROOT_VIS); p.str(W0, X23, 24)
        p.mov_imm(W0, 0x00000802); p.str(W0, X23, 28) # CWBackPixel | CWEventMask
        p.mov_imm(W0, 0x000F172A); p.str(W0, X23, 32) # back_pixel
        # EventMask: KeyPress(1) | ButtonPress(4) | PointerMotion(0x40) | Exposure(0x8000) | StructureNotify(0x20000)
        p.mov_imm(W0, 0x00028045); p.str(W0, X23, 36)
        p.mov(X0, X20); p.mov(X1, X23); p.mov_imm(X2, 40); p.bl("write_all")

        # 6. Send ChangeProperty (opcode 18) WM_NAME (atom 39) = STRING (atom 31)
        p.adr(X0, s_win_title); p.bl("strlen")
        p.mov(X24, X0)                                # title_len
        p.add_imm(X25, X24, 3); p.and_imm(X25, X25, ~3 & 0xFFFFFFFF)  # pad4
        p.mov(X0, X23); p.mov_imm(X1, 0); p.add_imm(X2, X25, 24); p.bl("memset")
        p.mov_imm(W0, 18); p.strb(W0, X23, 0)         # ChangeProperty
        p.strb(WZR, X23, 1)                           # mode = Replace (0)
        p.add_imm(X0, X25, 24); p.lsr_imm(X0, X0, 2); p.strh(W0, X23, 2)
        p.ldr(W0, STATE, ST_X11_WIN_ID); p.str(W0, X23, 4)
        p.mov_imm(W0, 39); p.str(W0, X23, 8)          # WM_NAME = 39
        p.mov_imm(W0, 31); p.str(W0, X23, 12)         # STRING = 31
        p.mov_imm(W0, 8);  p.strb(W0, X23, 16)        # format = 8-bit
        p.str(W24, X23, 20)                           # data len
        p.add_imm(X0, X23, 24); p.adr(X1, s_win_title); p.mov(X2, X24); p.bl("memcpy")
        p.mov(X0, X20); p.mov(X1, X23); p.add_imm(X2, X25, 24); p.bl("write_all")

        # 7. Send CreateGC (opcode 55, 16 bytes = 4 words)
        p.mov_imm(W0, 55); p.strb(W0, X23, 0)
        p.strb(WZR, X23, 1)
        p.mov_imm(W0, 4);  p.strh(W0, X23, 2)
        p.ldr(W0, STATE, ST_X11_GC_ID);  p.str(W0, X23, 4)
        p.ldr(W0, STATE, ST_X11_WIN_ID); p.str(W0, X23, 8)
        p.str(WZR, X23, 12)
        p.mov(X0, X20); p.mov(X1, X23); p.mov_imm(X2, 16); p.bl("write_all")

        # 8. Send MapWindow (opcode 8, 8 bytes = 2 words)
        p.mov_imm(W0, 8); p.strb(W0, X23, 0)
        p.strb(WZR, X23, 1)
        p.mov_imm(W0, 2); p.strh(W0, X23, 2)
        p.ldr(W0, STATE, ST_X11_WIN_ID); p.str(W0, X23, 4)
        p.mov(X0, X20); p.mov(X1, X23); p.mov_imm(X2, 8); p.bl("write_all")

        p.mov_imm(X0, 0); p.b(".done")

        p.label(".err_close")
        p.mov(X0, X20); p.syscall(SYS_close)
        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25], stack_bytes=160)

    # ==================================================================
    # x11_event_loop()
    # Main interactive browser loop: reads 32-byte X11 events directly via raw syscalls!
    # ==================================================================
    with p.func("x11_event_loop"):
        p.prologue([X19, X20, X21, X22, X23], stack_bytes=64)
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_X11_RUNNING)
        p.bl("x11_present")

        p.label(".ev_loop")
        p.ldr(X0, STATE, ST_X11_RUNNING)
        p.cbz(X0, ".quit")

        p.ldr(X0, STATE, ST_X11_FD)
        p.mov(X1, SP)                  # 32-byte event packet at [SP+0..31]
        p.mov_imm(X2, 32)
        p.bl("read_exact")
        p.cbnz(X0, ".quit")

        p.ldrb(W19, SP, 0)
        p.and_imm(W19, W19, 0x7F)      # strip SendEvent high bit

        p.cmp_imm(W19, 12); p.beq(".ev_expose")
        p.cmp_imm(W19, 22); p.beq(".ev_configure")
        p.cmp_imm(W19, 6);  p.beq(".ev_motion")
        p.cmp_imm(W19, 4);  p.beq(".ev_button")
        p.cmp_imm(W19, 2);  p.beq(".ev_key")
        p.b(".ev_loop")

        # --- Expose (12) ---
        p.label(".ev_expose")
        p.ldrh(W0, SP, 16)             # count
        p.cbnz(W0, ".ev_loop")
        p.bl("x11_present")
        p.b(".ev_loop")

        # --- ConfigureNotify (22) ---
        p.label(".ev_configure")
        p.ldrh(W20, SP, 20)            # new width
        p.ldrh(W21, SP, 22)            # new height
        p.cmp_imm(W20, 320); p.blo(".ev_loop")
        p.cmp_imm(W21, 200); p.blo(".ev_loop")
        p.cmp_imm(W20, 1440); p.bhi(".ev_loop")
        p.cmp_imm(W21, 1400); p.bhi(".ev_loop")
        p.ldr(X0, STATE, ST_WIN_W)
        p.ldr(X1, STATE, ST_WIN_H)
        p.cmp(X20, X0); p.bne(".do_resize")
        p.cmp(X21, X1); p.beq(".ev_loop")
        p.label(".do_resize")
        p.str(X20, STATE, ST_WIN_W)
        p.str(X21, STATE, ST_WIN_H)
        p.bl("html_parse_and_layout")
        p.bl("render_frame")
        p.bl("x11_present")
        p.b(".ev_loop")

        # --- MotionNotify (6): hover links ---
        p.label(".ev_motion")
        p.ldrsh(X0, SP, 24)            # event_x
        p.ldrsh(X1, SP, 26)            # event_y
        p.bl("_x11_hit_test_link")
        p.ldr(X1, STATE, ST_HOVER_LINK)
        p.cmp(X0, X1); p.beq(".ev_loop")
        p.str(X0, STATE, ST_HOVER_LINK)
        p.bl("render_frame")
        p.bl("x11_present")
        p.b(".ev_loop")

        # --- ButtonPress (4): wheel scroll, toolbar clicks, link clicks ---
        p.label(".ev_button")
        p.ldrb(W20, SP, 1)             # button detail (1=left, 4=wheel up, 5=wheel down)
        p.ldrsh(X21, SP, 24)           # mx
        p.ldrsh(X22, SP, 26)           # my

        p.cmp_imm(W20, 4); p.bne(".btn_chk5")
        p.mov_imm(X0, -64); p.bl("_x11_scroll_by")
        p.b(".ev_loop")

        p.label(".btn_chk5")
        p.cmp_imm(W20, 5); p.bne(".btn_chk1")
        p.mov_imm(X0, 64); p.bl("_x11_scroll_by")
        p.b(".ev_loop")

        p.label(".btn_chk1")
        p.cmp_imm(W20, 1); p.bne(".ev_loop")

        # Check top chrome toolbar (my < CHROME_TOP_H)
        p.cmp_imm(X22, CHROME_TOP_H); p.bge(".btn_page")
        # Back button (10..44)
        p.cmp_imm(X21, 10); p.blt(".ev_loop")
        p.cmp_imm(X21, 44); p.bgt(".btn_fwd")
        p.label(".act_back")
        p.ldr(X9, STATE, ST_HIST_POS)
        p.cmp_imm(X9, 1); p.blt(".ev_loop")
        p.sub_imm(X9, X9, 1)
        p.str(X9, STATE, ST_HIST_POS)
        p.ldr(X0, STATE, ST_PTR_HISTORY)
        p.add(X0, X0, X9, "lsl", 11)
        p.mov_imm(X1, 0)               # don't push history
        p.bl("navigate_to")
        p.bl("x11_present")
        p.b(".ev_loop")

        # Forward button (50..84)
        p.label(".btn_fwd")
        p.cmp_imm(X21, 50); p.blt(".ev_loop")
        p.cmp_imm(X21, 84); p.bgt(".btn_rel")
        p.ldr(X9, STATE, ST_HIST_POS)
        p.add_imm(X9, X9, 1)
        p.ldr(X10, STATE, ST_HIST_CNT)
        p.cmp(X9, X10); p.bge(".ev_loop")
        p.str(X9, STATE, ST_HIST_POS)
        p.ldr(X0, STATE, ST_PTR_HISTORY)
        p.add(X0, X0, X9, "lsl", 11)
        p.mov_imm(X1, 0)
        p.bl("navigate_to")
        p.bl("x11_present")
        p.b(".ev_loop")

        # Reload button (90..124)
        p.label(".btn_rel")
        p.cmp_imm(X21, 90); p.blt(".ev_loop")
        p.cmp_imm(X21, 124); p.bgt(".btn_url")
        p.label(".act_reload")
        p.ldr(X0, STATE, ST_PTR_URL)
        p.mov_imm(X1, 0)
        p.bl("navigate_to")
        p.bl("x11_present")
        p.b(".ev_loop")

        # URL bar (134 .. win_w - 112) — clicking green TLS badge (140..184) inspects X.509 cert!
        p.label(".btn_url")
        p.ldr(X23, STATE, ST_WIN_W)
        p.sub_imm(X9, X23, 112)
        p.cmp_imm(X21, 134); p.blt(".ev_loop")
        p.cmp(X21, X9); p.bgt(".btn_go")
        p.cmp_imm(X21, 184); p.bgt(".act_focus_url")
        p.ldr(X0, STATE, ST_IS_HTTPS); p.cbnz(X0, ".k_cert_info")
        p.label(".act_focus_url")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_URL_EDITING)
        p.ldr(X0, STATE, ST_PTR_URL_INPUT)
        p.ldr(X1, STATE, ST_PTR_URL)
        p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_URL_INPUT)
        p.sub(X0, X0, X1)
        p.str(X0, STATE, ST_URL_EDIT_LEN)
        p.bl("render_frame")
        p.bl("x11_present")
        p.b(".ev_loop")

        # GO button (win_w - 104 .. win_w - 60)
        p.label(".btn_go")
        p.sub_imm(X9, X23, 104)
        p.sub_imm(X10, X23, 60)
        p.cmp(X21, X9); p.blt(".ev_loop")
        p.cmp(X21, X10); p.bgt(".btn_home")
        p.ldr(X0, STATE, ST_URL_EDITING)
        p.cbz(X0, ".act_reload")
        p.ldr(X0, STATE, ST_PTR_URL_INPUT)
        p.mov_imm(X1, 1)
        p.bl("navigate_to")
        p.bl("x11_present")
        p.b(".ev_loop")

        # HOME button (win_w - 54 .. win_w - 10)
        p.label(".btn_home")
        p.sub_imm(X9, X23, 54)
        p.cmp(X21, X9); p.blt(".ev_loop")
        p.adr(X0, s_home_url); p.mov_imm(X1, 1); p.bl("navigate_to")
        p.bl("x11_present")
        p.b(".ev_loop")

        # Click inside page viewport -> cancel URL edit, hit-test <input> forms, else follow link!
        p.label(".btn_page")
        p.ldr(X0, STATE, ST_URL_EDITING)
        p.cbz(X0, ".btn_inp_chk")
        p.str(XZR, STATE, ST_URL_EDITING)
        p.bl("render_frame")
        p.bl("x11_present")

        # Hit-test interactive HTML <input> boxes & submit buttons
        p.label(".btn_inp_chk")
        p.ldr(X9, STATE, ST_INP_CNT)
        p.cbz(X9, ".btn_unfocus_inp")
        p.sub_imm(X10, X22, CHROME_TOP_H); p.ldr(X11, STATE, ST_SCROLL_Y); p.add(X10, X10, X11)  # doc_y
        p.ldr(X11, STATE, ST_PTR_URL_INPUT); p.add_imm(X11, X11, FORM_INP_OFF)
        p.mov_imm(X12, 0)
        p.label(".bi_loop")
        p.cmp(X12, X9); p.bhs(".btn_unfocus_inp")
        p.add(X13, X11, X12, "lsl", 8)
        p.ldrsw(X14, X13, INP_OFF_X); p.cmp(X21, X14); p.blt(".bi_next")
        p.ldrsw(X15, X13, INP_OFF_W); p.add(X14, X14, X15); p.cmp(X21, X14); p.bge(".bi_next")
        p.ldrsw(X14, X13, INP_OFF_Y); p.cmp(X10, X14); p.blt(".bi_next")
        p.ldrsw(X15, X13, INP_OFF_H); p.add(X14, X14, X15); p.cmp(X10, X14); p.bge(".bi_next")
        # Hit widget X12!
        p.ldr(W0, X13, INP_OFF_SUBMIT)
        p.tst_imm(W0, 1); p.bne(".bi_submit")
        p.str(X12, STATE, ST_INP_FOCUS)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")
        p.label(".bi_submit")
        p.ldr(X0, STATE, ST_INP_FOCUS)
        p.cmp_imm(X0, 0); p.bge(".act_submit_form")
        p.sub_imm(X0, X12, 1); p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt")
        p.b(".act_submit_form")
        p.label(".bi_next")
        p.add_imm(X12, X12, 1); p.b(".bi_loop")

        p.label(".btn_unfocus_inp")
        p.ldr(X0, STATE, ST_INP_FOCUS)
        p.cmp_imm(X0, 0); p.blt(".btn_link_chk")
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_INP_FOCUS)
        p.bl("render_frame"); p.bl("x11_present")

        p.label(".btn_link_chk")
        p.mov(X0, X21); p.mov(X1, X22); p.bl("_x11_hit_test_link")
        p.cmp_imm(X0, 0); p.blt(".ev_loop")
        # Resolve clicked link href against current URL and navigate (or jump to #anchor)!
        p.ldr(X1, STATE, ST_PTR_LINKS)
        p.add(X0, X1, X0, "lsl", 8)
        p.add_imm(X0, X0, LINK_OFF_HREF)
        p.ldrb(W2, X0, 0)
        p.cmp_imm(W2, ord("#")); p.bne(".btn_nav_url")
        p.add_imm(X0, X0, 1); p.bl("find_anchor_y")
        p.cmp_imm(X0, 0); p.blt(".ev_loop")
        p.ldr(X1, STATE, ST_SCROLL_Y)
        p.sub(X0, X0, X1)
        p.bl("_x11_scroll_by")
        p.b(".ev_loop")
        p.label(".btn_nav_url")
        p.ldr(X1, STATE, ST_PTR_SCRATCH)
        p.bl("resolve_url")
        p.mov_imm(X1, 1)
        p.bl("navigate_to")
        p.bl("x11_present")
        p.b(".ev_loop")

        # --- KeyPress (2) ---
        p.label(".ev_key")
        p.ldrb(W20, SP, 1)             # keycode
        p.ldrh(W21, SP, 28)            # modifier state (bit 0 = Shift)

        p.ldr(X0, STATE, ST_URL_EDITING)
        p.cbnz(X0, ".key_url_edit")

        p.ldr(X0, STATE, ST_INP_FOCUS)
        p.cmp_imm(X0, 0); p.bge(".key_inp_edit")

        p.ldr(X0, STATE, ST_FIND_MODE)
        p.cmp_imm(X0, 1); p.beq(".key_find_edit")

        # Normal browsing shortcuts
        p.cmp_imm(W20, 9);   p.beq(".k_esc")         # Escape (clear find or quit)
        p.cmp_imm(W20, 24);  p.beq(".quit")          # q
        p.cmp_imm(W20, 61);  p.beq(".k_find_start")  # / -> interactive Find-in-Page!
        p.cmp_imm(W20, 57);  p.beq(".k_find_next")   # n -> next Find match!
        p.cmp_imm(W20, 30);  p.beq(".k_view_src")    # u -> toggle View-Source!
        p.cmp_imm(W20, 54);  p.beq(".k_cert_info")   # c -> TLS 1.3 & X.509 Certificate Inspector!
        p.cmp_imm(W20, 116); p.beq(".k_down")        # Down arrow
        p.cmp_imm(W20, 44);  p.beq(".k_down")        # j
        p.cmp_imm(W20, 111); p.beq(".k_up")          # Up arrow
        p.cmp_imm(W20, 45);  p.beq(".k_up")          # k
        p.cmp_imm(W20, 117); p.beq(".k_pgdn")        # PageDown
        p.cmp_imm(W20, 65);  p.beq(".k_pgdn")        # Space
        p.cmp_imm(W20, 112); p.beq(".k_pgup")        # PageUp
        p.cmp_imm(W20, 110); p.beq(".k_home")        # Home
        p.cmp_imm(W20, 115); p.beq(".k_end")         # End
        p.cmp_imm(W20, 27);  p.beq(".act_reload")    # r
        p.cmp_imm(W20, 22);  p.beq(".act_back")      # BackSpace
        p.cmp_imm(W20, 113); p.beq(".act_back")      # Left arrow
        p.cmp_imm(W20, 46);  p.beq(".act_focus_url") # l
        p.b(".ev_loop")

        p.label(".k_down")
        p.mov_imm(X0, 48); p.bl("_x11_scroll_by"); p.b(".ev_loop")
        p.label(".k_up")
        p.mov_imm(X0, -48); p.bl("_x11_scroll_by"); p.b(".ev_loop")
        p.label(".k_pgdn")
        p.ldr(X0, STATE, ST_WIN_H); p.sub_imm(X0, X0, CHROME_TOP_H + CHROME_BOT_H + 60)
        p.bl("_x11_scroll_by"); p.b(".ev_loop")
        p.label(".k_pgup")
        p.ldr(X0, STATE, ST_WIN_H); p.sub_imm(X0, X0, CHROME_TOP_H + CHROME_BOT_H + 60)
        p.neg(X0, X0); p.bl("_x11_scroll_by"); p.b(".ev_loop")
        p.label(".k_home")
        p.mov_imm(X0, -999999); p.bl("_x11_scroll_by"); p.b(".ev_loop")
        p.label(".k_end")
        p.mov_imm(X0, 999999); p.bl("_x11_scroll_by"); p.b(".ev_loop")

        p.label(".k_cert_info")
        p.ldr(X0, STATE, ST_IS_HTTPS); p.cbz(X0, ".ev_loop")
        p.ldr(X0, STATE, ST_PTR_HTTP_BODY)
        p.adr(X1, s_cert_hdr); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_HOST); p.bl("tls_format_info")
        p.adr(X1, s_cert_ftr); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_HTTP_BODY)
        p.sub(X0, X0, X1)
        p.str(X1, STATE, ST_HTTP_BODY_PTR)
        p.str(X0, STATE, ST_HTTP_BODY_LEN)
        p.str(XZR, STATE, ST_CONTENT_TYPE)
        p.str(XZR, STATE, ST_SCROLL_Y)
        p.bl("html_parse_and_layout")
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".k_esc")
        p.ldr(X0, STATE, ST_FIND_MODE)
        p.cbz(X0, ".quit")
        p.str(XZR, STATE, ST_FIND_MODE)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".k_find_start")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_FIND_MODE)
        p.str(XZR, STATE, ST_FIND_LEN)
        p.str(XZR, STATE, ST_FIND_MATCHES)
        p.str(XZR, STATE, ST_FIND_CUR)
        p.ldr(X0, STATE, ST_PTR_STATUS); p.strb(WZR, X0, FIND_Q_OFF)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".k_find_next")
        p.ldr(X0, STATE, ST_FIND_MODE)
        p.cmp_imm(X0, 2); p.bne(".ev_loop")
        p.ldr(X1, STATE, ST_FIND_MATCHES)
        p.cbz(X1, ".ev_loop")
        p.ldr(X0, STATE, ST_FIND_CUR)
        p.add_imm(X0, X0, 1)
        p.cmp(X0, X1); p.csel(X0, XZR, X0, "hs")
        p.bl("_x11_find_jump")
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        # Toggle raw HTML View-Source mode (`u` key)!
        p.label(".k_view_src")
        p.ldr(X0, STATE, ST_CONTENT_TYPE)
        p.eor_imm(X0, X0, 1)
        p.str(X0, STATE, ST_CONTENT_TYPE)
        p.bl("html_parse_and_layout"); p.bl("render_frame"); p.bl("x11_present")
        p.b(".ev_loop")

        # Interactive Find-in-Page typing mode!
        p.label(".key_find_edit")
        p.cmp_imm(W20, 9); p.bne(".kf_ret")          # Escape -> cancel find
        p.str(XZR, STATE, ST_FIND_MODE)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".kf_ret")
        p.cmp_imm(W20, 36); p.bne(".kf_bs")          # Return -> highlight & jump to first match!
        p.mov_imm(X0, 2); p.str(X0, STATE, ST_FIND_MODE)
        p.mov_imm(X0, 0); p.bl("_x11_find_jump")
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".kf_bs")
        p.cmp_imm(W20, 22); p.bne(".kf_char")        # BackSpace
        p.ldr(X9, STATE, ST_FIND_LEN)
        p.cbz(X9, ".ev_loop")
        p.sub_imm(X9, X9, 1); p.str(X9, STATE, ST_FIND_LEN)
        p.ldr(X10, STATE, ST_PTR_STATUS); p.add_imm(X10, X10, FIND_Q_OFF)
        p.strb_reg(WZR, X10, X9)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".kf_char")
        p.cmp_imm(W20, 128); p.bhs(".ev_loop")
        p.tst_imm(W21, 1); p.bne(".kf_sh")
        p.adr(X9, lbl_km_norm); p.b(".kf_lu")
        p.label(".kf_sh")
        p.adr(X9, lbl_km_shift)
        p.label(".kf_lu")
        p.ldrb_reg(W0, X9, X20)
        p.cbz(W0, ".ev_loop")
        p.ldr(X10, STATE, ST_FIND_LEN)
        p.cmp_imm(X10, 48); p.bhs(".ev_loop")
        p.ldr(X11, STATE, ST_PTR_STATUS); p.add_imm(X11, X11, FIND_Q_OFF)
        p.strb_reg(W0, X11, X10)
        p.add_imm(X10, X10, 1)
        p.strb_reg(WZR, X11, X10)
        p.str(X10, STATE, ST_FIND_LEN)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        # URL bar typing mode!
        p.label(".key_url_edit")
        p.cmp_imm(W20, 9); p.bne(".ke_ret")          # Escape -> cancel
        p.str(XZR, STATE, ST_URL_EDITING)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".ke_ret")
        p.cmp_imm(W20, 36); p.bne(".ke_bs")          # Return -> navigate!
        p.ldr(X0, STATE, ST_PTR_URL_INPUT)
        p.mov_imm(X1, 1); p.bl("navigate_to"); p.bl("x11_present")
        p.b(".ev_loop")

        p.label(".ke_bs")
        p.cmp_imm(W20, 22); p.bne(".ke_char")        # BackSpace
        p.ldr(X9, STATE, ST_URL_EDIT_LEN)
        p.cbz(X9, ".ev_loop")
        p.sub_imm(X9, X9, 1)
        p.str(X9, STATE, ST_URL_EDIT_LEN)
        p.ldr(X10, STATE, ST_PTR_URL_INPUT)
        p.strb_reg(WZR, X10, X9)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".ke_char")
        p.cmp_imm(W20, 128); p.bhs(".ev_loop")
        p.tst_imm(W21, 1); p.bne(".ke_sh")
        p.adr(X9, lbl_km_norm); p.b(".ke_lu")
        p.label(".ke_sh")
        p.adr(X9, lbl_km_shift)
        p.label(".ke_lu")
        p.ldrb_reg(W0, X9, X20)
        p.cbz(W0, ".ev_loop")
        p.ldr(X10, STATE, ST_URL_EDIT_LEN)
        p.cmp_imm(X10, 1000); p.bhs(".ev_loop")
        p.ldr(X11, STATE, ST_PTR_URL_INPUT)
        p.strb_reg(W0, X11, X10)
        p.add_imm(X10, X10, 1)
        p.strb_reg(WZR, X11, X10)
        p.str(X10, STATE, ST_URL_EDIT_LEN)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        # Interactive HTML <input> typing mode! (X0 = focused slot idx)
        p.label(".key_inp_edit")
        p.ldr(X22, STATE, ST_PTR_URL_INPUT); p.add_imm(X22, X22, FORM_INP_OFF)
        p.add(X22, X22, X0, "lsl", 8)  # X22 = focused input slot ptr
        p.cmp_imm(W20, 9); p.bne(".ki_ret")          # Escape -> unfocus
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_INP_FOCUS)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".ki_ret")
        p.cmp_imm(W20, 36); p.bne(".ki_bs")          # Return -> submit HTML <form> GET!
        p.ldr(X0, STATE, ST_INP_FOCUS)
        p.b(".act_submit_form")

        p.label(".ki_bs")
        p.cmp_imm(W20, 22); p.bne(".ki_char")
        p.ldr(W9, X22, INP_OFF_VLEN)
        p.cbz(W9, ".ev_loop")
        p.sub_imm(W9, W9, 1); p.str(W9, X22, INP_OFF_VLEN)
        p.add_imm(X10, X22, INP_OFF_VAL); p.strb_reg(WZR, X10, X9)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        p.label(".ki_char")
        p.cmp_imm(W20, 128); p.bhs(".ev_loop")
        p.tst_imm(W21, 1); p.bne(".ki_sh")
        p.adr(X9, lbl_km_norm); p.b(".ki_lu")
        p.label(".ki_sh")
        p.adr(X9, lbl_km_shift)
        p.label(".ki_lu")
        p.ldrb_reg(W0, X9, X20); p.cbz(W0, ".ev_loop")
        p.ldr(W10, X22, INP_OFF_VLEN); p.cmp_imm(W10, 100); p.bhs(".ev_loop")
        p.add_imm(X11, X22, INP_OFF_VAL); p.strb_reg(W0, X11, X10)
        p.add_imm(W10, W10, 1); p.strb_reg(WZR, X11, X10)
        p.str(W10, X22, INP_OFF_VLEN)
        p.bl("render_frame"); p.bl("x11_present"); p.b(".ev_loop")

        # Submit HTML GET or POST form for text input slot X0!
        p.label(".act_submit_form")
        p.ldr(X22, STATE, ST_PTR_URL_INPUT); p.add_imm(X22, X22, FORM_INP_OFF)
        p.add(X22, X22, X0, "lsl", 8)
        p.ldr(X23, STATE, ST_PTR_SCRATCH); p.add_imm(X23, X23, 0x400)  # target URL buf
        p.add_imm(X0, X22, INP_OFF_ACTION)
        p.ldrb(W1, X0, 0); p.cbnz(W1, ".sf_res")
        p.mov(X0, X23); p.ldr(X1, STATE, ST_PTR_URL); p.bl("strcpy_end"); p.mov(X21, X0); p.b(".sf_chk_post")
        p.label(".sf_res")
        p.mov(X1, X23); p.bl("resolve_url")
        p.mov(X0, X23); p.bl("strlen"); p.add(X21, X23, X0)

        p.label(".sf_chk_post")
        p.ldr(W0, X22, INP_OFF_SUBMIT)
        p.tst_imm(W0, 2); p.bne(".sf_do_post")

        # GET: append `?name=url_encoded_val` directly to URL
        p.mov_imm(W0, ord("?")); p.strb_post(W0, X21, 1)
        p.b(".sf_write_kv")

        # POST: build `name=url_encoded_val` at BUF_SCRATCH + 0xE800 & set ST_POST_PTR/LEN!
        p.label(".sf_do_post")
        p.ldr(X21, STATE, ST_PTR_SCRATCH); p.mov_imm(X9, 0xE800); p.add(X21, X21, X9)
        p.str(X21, STATE, ST_POST_PTR)

        p.label(".sf_write_kv")
        p.mov(X0, X21); p.add_imm(X1, X22, INP_OFF_NAME); p.bl("strcpy_end"); p.mov(X21, X0)
        p.mov_imm(W0, ord("=")); p.strb_post(W0, X21, 1)
        p.add_imm(X9, X22, INP_OFF_VAL)
        p.label(".sf_enc")
        p.ldrb_post(W0, X9, 1); p.cbz(W0, ".sf_go")
        p.cmp_imm(W0, ord(" ")); p.bne(".sf_st")
        p.mov_imm(W0, ord("+"))
        p.label(".sf_st")
        p.strb_post(W0, X21, 1); p.b(".sf_enc")
        p.label(".sf_go")
        p.strb(WZR, X21, 0)
        p.ldr(W0, X22, INP_OFF_SUBMIT)
        p.tst_imm(W0, 2); p.beq(".sf_nav")
        p.ldr(X1, STATE, ST_POST_PTR); p.sub(X0, X21, X1); p.str(X0, STATE, ST_POST_LEN)
        p.label(".sf_nav")
        p.mov(X0, X23); p.mov_imm(X1, 1); p.bl("navigate_to"); p.bl("x11_present")
        p.b(".ev_loop")

        p.label(".quit")
        p.ldr(X0, STATE, ST_X11_FD)
        p.cmp_imm(X0, 0); p.blt(".done")
        p.syscall(SYS_close)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23], stack_bytes=64)
