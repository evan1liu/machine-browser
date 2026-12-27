"""Native Apple Silicon macOS AppKit + CoreGraphics GUI in pure raw AArch64 machine code.

ZERO C/ObjC/Swift compiler, ZERO clang/ld/as, ZERO X11, ZERO WebKit/Chromium!
Calls macOS AppKit (`NSApplication`, `NSWindow`, `CALayer`) & CoreGraphics (`CGImageCreate`)
directly via raw ARM64 `objc_msgSend` + `LC_DYLD_INFO_ONLY` bindings, blitting `BUF_FB`
straight to a hardware-composited native macOS window!
"""
from __future__ import annotations
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W9, W10, W11, W12, W13, W14, W15,
    W20, W21, W22, W23, W24, W25, WZR,
)
from .program import Program
from .state import (
    ST_WIN_W, ST_WIN_H, ST_SCROLL_Y, ST_HOVER_LINK, ST_URL_EDITING, ST_URL_EDIT_LEN,
    ST_HIST_CNT, ST_HIST_POS, ST_FIND_MODE, ST_FIND_LEN, ST_FIND_MATCHES, ST_FIND_CUR, FIND_Q_OFF,
    ST_INP_CNT, ST_INP_FOCUS, FORM_INP_OFF, INP_OFF_X, INP_OFF_Y, INP_OFF_W, INP_OFF_H,
    INP_OFF_VLEN, INP_OFF_SUBMIT, INP_OFF_NAME, INP_OFF_ACTION, INP_OFF_VAL,
    ST_HTTP_BODY_PTR, ST_HTTP_BODY_LEN, ST_CONTENT_TYPE, ST_IS_HTTPS, ST_POST_PTR, ST_POST_LEN,
    ST_X11_FD, ST_X11_RID_BASE, ST_X11_RID_MASK, ST_X11_ROOT_WIN, ST_X11_ROOT_VIS, ST_X11_RUNNING,
    ST_PTR_URL, ST_PTR_HOST, ST_PTR_URL_INPUT, ST_PTR_STATUS, ST_PTR_SCRATCH, ST_PTR_HISTORY,
    ST_PTR_LINKS, ST_PTR_FB, ST_PTR_HTTP_BODY, CHROME_TOP_H, CHROME_BOT_H,
)
from .mod_html import LINK_OFF_HREF

MACOS_DYLIBS = [
    "/usr/lib/libSystem.B.dylib",
    "/usr/lib/libobjc.A.dylib",
    "/System/Library/Frameworks/AppKit.framework/AppKit",
    "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
]

# Reuse unused X11 state slots for native macOS Cocoa/CG object handles
ST_MAC_APP   = ST_X11_FD
ST_MAC_WIN   = ST_X11_RID_BASE
ST_MAC_VIEW  = ST_X11_RID_MASK
ST_MAC_LAYER = ST_X11_ROOT_WIN
ST_MAC_CS    = ST_X11_ROOT_VIS


def emit_macos(p: Program) -> None:
    """Emit `x11_connect_and_open`, `x11_present`, and `x11_event_loop` backed by native macOS AppKit."""
    g_getcls = p.import_sym(2, "_objc_getClass")
    g_sel    = p.import_sym(2, "_sel_registerName")
    g_msg    = p.import_sym(2, "_objc_msgSend")
    g_apush  = p.import_sym(2, "_objc_autoreleasePoolPush")
    g_apop   = p.import_sym(2, "_objc_autoreleasePoolPop")
    g_rlmode = p.import_sym(3, "_NSDefaultRunLoopMode")
    g_cs     = p.import_sym(4, "_CGColorSpaceCreateDeviceRGB")
    g_dp     = p.import_sym(4, "_CGDataProviderCreateWithData")
    g_img    = p.import_sym(4, "_CGImageCreate")
    g_imgrel = p.import_sym(4, "_CGImageRelease")
    g_dprel  = p.import_sym(4, "_CGDataProviderRelease")

    # Interned Objective-C class & selector strings
    c_nsapp = p.cstr("NSApplication"); c_nswin = p.cstr("NSWindow")
    c_nsstr = p.cstr("NSString");      c_nsdat = p.cstr("NSDate")
    c_nspb  = p.cstr("NSPasteboard")
    sel = {k: p.cstr(v) for k, v in {
        "sharedApp": "sharedApplication", "setPolicy": "setActivationPolicy:",
        "finish": "finishLaunching",
        "alloc": "alloc", "initWin": "initWithContentRect:styleMask:backing:defer:",
        "setTitle": "setTitle:", "strUtf8": "stringWithUTF8String:",
        "setRel": "setReleasedWhenClosed:", "setMov": "setAcceptsMouseMovedEvents:",
        "cView": "contentView", "setWants": "setWantsLayer:", "layer": "layer",
        "setScale": "setContentsScale:",
        "makeKey": "makeKeyAndOrderFront:", "activate": "activateIgnoringOtherApps:",
        "setCont": "setContents:", "isVis": "isVisible", "bounds": "bounds",
        "distFut": "distantFuture", "nextEv": "nextEventMatchingMask:untilDate:inMode:dequeue:",
        "sendEv": "sendEvent:", "type": "type", "loc": "locationInWindow",
        "scrollY": "scrollingDeltaY", "keyCode": "keyCode", "mods": "modifierFlags",
        "chars": "characters", "charsNoMod": "charactersIgnoringModifiers", "utf8": "UTF8String",
        "genPb": "generalPasteboard", "strType": "stringForType:",
    }.items()}
    s_title = p.cstr("AArch64 Pure Machine-Code Web Browser")
    s_pb_ut = p.cstr("public.utf8-plain-text")
    s_home  = p.cstr("about:home")
    s_chdr  = p.cstr("<style>h1{color:#34d399}</style><h1>TLS 1.3 &amp; X.509 Certificate Inspector</h1><pre>")
    s_cftr  = p.cstr("</pre><p>Press <b>r</b> to return.</p>")
    s_hex   = p.cstr("0123456789ABCDEF")

    def get_cls(lbl):
        p.adr(X0, lbl); p.call_import(g_getcls)

    def get_sel(key, dst=X1):
        p.adr(X0, sel[key]); p.call_import(g_sel)
        if dst is not X0: p.mov(dst, X0)

    def msg0(obj_reg, skey):
        p.mov(X27, obj_reg) if obj_reg is not X27 else None
        p.adr(X0, sel[skey]); p.call_import(g_sel)
        p.mov(X1, X0); p.mov(X0, X27); p.call_import(g_msg)

    def msg1(obj_reg, skey, a1_fn):
        p.str(obj_reg, SP, 48)
        p.adr(X0, sel[skey]); p.call_import(g_sel)
        p.mov(X1, X0); a1_fn(); p.ldr(X0, SP, 48); p.call_import(g_msg)

    # ==================================================================
    # x11_present(): Blit 2x Retina BUF_FB (32bpp XRGB) -> CGImage (0x2006) -> CALayer.contents!
    # ==================================================================
    with p.func("x11_present"):
        p.prologue([X19, X20, X21, X22, X23], stack_bytes=64)
        p.ldr(X19, STATE, ST_MAC_LAYER); p.cbz(X19, ".done")
        p.ldr(X20, STATE, ST_WIN_W); p.ldr(X21, STATE, ST_WIN_H)
        p.lsl_imm(X20, X20, 1); p.lsl_imm(X21, X21, 1)  # 2x Retina physical pixels!
        # provider = CGDataProviderCreateWithData(NULL, BUF_FB, w*h*4, NULL)
        p.mov_imm(X0, 0); p.ldr(X1, STATE, ST_PTR_FB)
        p.mul(X2, X20, X21); p.lsl_imm(X2, X2, 2); p.mov_imm(X3, 0)
        p.call_import(g_dp); p.mov(X22, X0); p.cbz(X22, ".done")
        # img = CGImageCreate(w, h, 8, 32, w*4, cs, 0x2006, prov, NULL, 0, 0)
        p.stp(XZR, XZR, SP, 0); p.stp(XZR, XZR, SP, 16)
        p.mov(X0, X20); p.mov(X1, X21); p.mov_imm(X2, 8); p.mov_imm(X3, 32)
        p.lsl_imm(X4, X20, 2); p.ldr(X5, STATE, ST_MAC_CS); p.mov_imm(X6, 0x2006); p.mov(X7, X22)
        p.call_import(g_img); p.mov(X23, X0); p.cbz(X23, ".rel_dp")
        # [layer setContents:img]
        p.adr(X0, sel["setCont"]); p.call_import(g_sel)
        p.mov(X1, X0); p.mov(X0, X19); p.mov(X2, X23); p.call_import(g_msg)
        p.mov(X0, X23); p.call_import(g_imgrel)
        p.label(".rel_dp")
        p.mov(X0, X22); p.call_import(g_dprel)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23], stack_bytes=64)

    # ==================================================================
    # x11_connect_and_open() -> X0: 0 on success
    # Creates native NSApplication + NSWindow + layer-backed NSView!
    # ==================================================================
    with p.func("x11_connect_and_open"):
        p.prologue([X19, X20, X21, X22, X27], stack_bytes=64)
        p.call_import(g_cs); p.str(X0, STATE, ST_MAC_CS)
        get_cls(c_nsapp); msg0(X0, "sharedApp"); p.mov(X19, X0); p.str(X19, STATE, ST_MAC_APP)
        msg1(X19, "setPolicy", lambda: p.mov_imm(X2, 0))
        msg0(X19, "finish")
        # win = [[NSWindow alloc] initWithContentRect:{80,80,w,h} styleMask:15 backing:2 defer:0]
        get_cls(c_nswin); msg0(X0, "alloc"); p.mov(X20, X0)
        p.adr(X0, sel["initWin"]); p.call_import(g_sel); p.mov(X1, X0)
        p.mov_imm(X9, 80); p.scvtf_dx(0, X9); p.scvtf_dx(1, X9)
        p.ldr(X9, STATE, ST_WIN_W); p.scvtf_dx(2, X9)
        p.ldr(X9, STATE, ST_WIN_H); p.scvtf_dx(3, X9)
        p.mov(X0, X20); p.mov_imm(X2, 15); p.mov_imm(X3, 2); p.mov_imm(X4, 0)
        p.call_import(g_msg); p.mov(X20, X0); p.str(X20, STATE, ST_MAC_WIN)
        # Set title, disable release-on-close, enable hover mouse-moved events
        get_cls(c_nsstr); msg1(X0, "strUtf8", lambda: p.adr(X2, s_title)); p.mov(X21, X0)
        msg1(X20, "setTitle", lambda: p.mov(X2, X21))
        msg1(X20, "setRel", lambda: p.mov_imm(X2, 0))
        msg1(X20, "setMov", lambda: p.mov_imm(X2, 1))
        # view = [win contentView]; [view setWantsLayer:1]; layer = [view layer]; [layer setContentsScale:2.0]
        msg0(X20, "cView"); p.mov(X21, X0); p.str(X21, STATE, ST_MAC_VIEW)
        msg1(X21, "setWants", lambda: p.mov_imm(X2, 1))
        msg0(X21, "layer"); p.mov(X22, X0); p.str(X22, STATE, ST_MAC_LAYER)
        p.adr(X0, sel["setScale"]); p.call_import(g_sel)
        p.mov(X1, X0); p.mov(X0, X22); p.mov_imm(X9, 2); p.scvtf_dx(0, X9); p.call_import(g_msg)
        # Show & focus native window!
        msg1(X20, "makeKey", lambda: p.mov_imm(X2, 0))
        msg1(X19, "activate", lambda: p.mov_imm(X2, 1))
        p.mov_imm(X0, 0)
        p.epilogue([X19, X20, X21, X22, X27], stack_bytes=64)

    # ==================================================================
    # x11_event_loop(): Native macOS Cocoa event loop (Click, Hover, Trackpad, Keyboard, Resize!)
    # ==================================================================
    with p.func("x11_event_loop"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_X11_RUNNING)
        p.bl("x11_present")

        p.label(".ev_loop")
        p.ldr(X0, STATE, ST_X11_RUNNING); p.cbz(X0, ".quit")
        p.call_import(g_apush); p.str(X0, SP, 32)  # autorelease pool

        # Check if user closed the native window via red traffic-light button!
        p.ldr(X0, STATE, ST_MAC_WIN); msg0(X0, "isVis")
        p.cbz(X0, ".quit_pop")

        # Check live native window resize via [view bounds] -> D2=w, D3=h!
        p.ldr(X0, STATE, ST_MAC_VIEW); msg0(X0, "bounds")
        p.fcvtzs_xd(X20, 2); p.fcvtzs_xd(X21, 3)
        p.cmp_imm(X20, 320); p.blt(".next_ev"); p.cmp_imm(X20, 1440); p.bgt(".next_ev")
        p.cmp_imm(X21, 200); p.blt(".next_ev"); p.cmp_imm(X21, 1400); p.bgt(".next_ev")
        p.ldr(X0, STATE, ST_WIN_W); p.ldr(X1, STATE, ST_WIN_H)
        p.cmp(X20, X0); p.bne(".do_rsz"); p.cmp(X21, X1); p.beq(".next_ev")
        p.label(".do_rsz")
        p.str(X20, STATE, ST_WIN_W); p.str(X21, STATE, ST_WIN_H)
        p.bl("html_parse_and_layout"); p.bl("render_frame"); p.bl("x11_present")

        # ev = [app nextEventMatchingMask:-1 untilDate:[NSDate distantFuture] inMode:*NSDefaultRunLoopMode dequeue:1]
        p.label(".next_ev")
        get_cls(c_nsdat); msg0(X0, "distFut"); p.mov(X24, X0)
        p.adr(X0, sel["nextEv"]); p.call_import(g_sel); p.mov(X1, X0)
        p.ldr(X0, STATE, ST_MAC_APP)
        p.mov_imm(X2, -1); p.mov(X3, X24)
        p.load_import(X4, g_rlmode); p.ldr(X4, X4, 0)
        p.mov_imm(X5, 1); p.call_import(g_msg)
        p.mov(X19, X0); p.cbz(X19, ".ev_pop")      # X19 = NSEvent*

        msg0(X19, "type"); p.mov(X20, X0)
        p.cmp_imm(X20, 1);  p.beq(".ev_click")     # NSLeftMouseDown
        p.cmp_imm(X20, 5);  p.beq(".ev_move")      # NSMouseMoved
        p.cmp_imm(X20, 22); p.beq(".ev_scroll")    # NSScrollWheel
        p.cmp_imm(X20, 10); p.beq(".ev_key")       # NSKeyDown

        p.label(".ev_fwd")
        p.ldr(X0, STATE, ST_MAC_APP)
        msg1(X0, "sendEv", lambda: p.mov(X2, X19))
        p.b(".ev_pop")

        # --- Trackpad / Mouse Wheel Scroll (22) ---
        p.label(".ev_scroll")
        msg0(X19, "scrollY"); p.fcvtzs_xd(X0, 0)
        p.cbz(X0, ".ev_pop")
        p.neg(X0, X0); p.lsl_imm(X0, X0, 2)        # natural scroll * -4 px
        p.bl("_x11_scroll_by"); p.b(".ev_pop")

        # --- Mouse Hover (5) ---
        p.label(".ev_move")
        msg0(X19, "loc"); p.fcvtzs_xd(X21, 0); p.fcvtzs_xd(X22, 1)
        p.ldr(X9, STATE, ST_WIN_H); p.sub(X22, X9, X22); p.sub_imm(X22, X22, 1)
        p.mov(X0, X21); p.mov(X1, X22); p.bl("_x11_hit_test_link")
        p.ldr(X1, STATE, ST_HOVER_LINK); p.cmp(X0, X1); p.beq(".ev_pop")
        p.str(X0, STATE, ST_HOVER_LINK); p.b(".ev_redraw")

        # --- Left Click (1) ---
        p.label(".ev_click")
        msg0(X19, "loc"); p.fcvtzs_xd(X21, 0); p.fcvtzs_xd(X22, 1)
        p.ldr(X9, STATE, ST_WIN_H); p.sub(X22, X9, X22); p.sub_imm(X22, X22, 1)
        # Click in native macOS titlebar or outside content bounds -> pass straight to AppKit!
        p.cmp_imm(X22, 0); p.blt(".ev_fwd")
        p.cmp_imm(X21, 0); p.blt(".ev_fwd")
        p.ldr(X9, STATE, ST_WIN_W); p.cmp(X21, X9); p.bge(".ev_fwd")
        p.ldr(X9, STATE, ST_WIN_H); p.cmp(X22, X9); p.bge(".ev_fwd")
        p.cmp_imm(X22, CHROME_TOP_H); p.bge(".btn_page")
        # Back (10..44), Fwd (50..84), Reload (90..124), URL/TLS (134..w-112), GO (w-104..w-60), Home (w-54..)
        p.cmp_imm(X21, 10); p.blt(".ev_pop"); p.cmp_imm(X21, 44); p.bgt(".btn_fwd")
        p.label(".act_back")
        p.ldr(X9, STATE, ST_HIST_POS); p.cmp_imm(X9, 1); p.blt(".ev_pop")
        p.sub_imm(X9, X9, 1); p.str(X9, STATE, ST_HIST_POS)
        p.ldr(X0, STATE, ST_PTR_HISTORY); p.add(X0, X0, X9, "lsl", 11)
        p.mov_imm(X1, 0); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")

        p.label(".btn_fwd")
        p.cmp_imm(X21, 50); p.blt(".ev_pop"); p.cmp_imm(X21, 84); p.bgt(".btn_rel")
        p.ldr(X9, STATE, ST_HIST_POS); p.add_imm(X9, X9, 1)
        p.ldr(X10, STATE, ST_HIST_CNT); p.cmp(X9, X10); p.bge(".ev_pop")
        p.str(X9, STATE, ST_HIST_POS)
        p.ldr(X0, STATE, ST_PTR_HISTORY); p.add(X0, X0, X9, "lsl", 11)
        p.mov_imm(X1, 0); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")

        p.label(".btn_rel")
        p.cmp_imm(X21, 90); p.blt(".ev_pop"); p.cmp_imm(X21, 124); p.bgt(".btn_url")
        p.label(".act_reload")
        p.ldr(X0, STATE, ST_PTR_URL); p.mov_imm(X1, 0); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")

        p.label(".btn_url")
        p.ldr(X23, STATE, ST_WIN_W); p.sub_imm(X9, X23, 112)
        p.cmp_imm(X21, 134); p.blt(".ev_pop"); p.cmp(X21, X9); p.bgt(".btn_go")
        p.cmp_imm(X21, 184); p.bgt(".act_focus_url")
        p.ldr(X0, STATE, ST_IS_HTTPS); p.cbnz(X0, ".k_cert_info")
        p.label(".act_focus_url")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_URL_EDITING)
        p.ldr(X0, STATE, ST_PTR_URL_INPUT); p.ldr(X1, STATE, ST_PTR_URL); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_URL_INPUT); p.sub(X0, X0, X1); p.str(X0, STATE, ST_URL_EDIT_LEN)
        p.b(".ev_redraw")

        p.label(".btn_go")
        p.sub_imm(X9, X23, 104); p.sub_imm(X10, X23, 60)
        p.cmp(X21, X9); p.blt(".ev_pop"); p.cmp(X21, X10); p.bgt(".btn_home")
        p.ldr(X0, STATE, ST_URL_EDITING); p.cbz(X0, ".act_reload")
        p.ldr(X0, STATE, ST_PTR_URL_INPUT); p.mov_imm(X1, 1); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")

        p.label(".btn_home")
        p.sub_imm(X9, X23, 54); p.cmp(X21, X9); p.blt(".ev_pop")
        p.adr(X0, s_home); p.mov_imm(X1, 1); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")

        # Click inside viewport: HTML <input> / Submit / #anchor / Link
        p.label(".btn_page")
        p.ldr(X0, STATE, ST_URL_EDITING); p.cbz(X0, ".bi_chk")
        p.str(XZR, STATE, ST_URL_EDITING); p.bl("render_frame"); p.bl("x11_present")
        p.label(".bi_chk")
        p.ldr(X9, STATE, ST_INP_CNT); p.cbz(X9, ".bi_unf")
        p.sub_imm(X10, X22, CHROME_TOP_H); p.ldr(X11, STATE, ST_SCROLL_Y); p.add(X10, X10, X11)
        p.ldr(X11, STATE, ST_PTR_URL_INPUT); p.add_imm(X11, X11, FORM_INP_OFF)
        p.mov_imm(X12, 0)
        p.label(".bi_l")
        p.cmp(X12, X9); p.bhs(".bi_unf")
        p.add(X13, X11, X12, "lsl", 8)
        p.ldrsw(X14, X13, INP_OFF_X); p.cmp(X21, X14); p.blt(".bi_n")
        p.ldrsw(X15, X13, INP_OFF_W); p.add(X14, X14, X15); p.cmp(X21, X14); p.bge(".bi_n")
        p.ldrsw(X14, X13, INP_OFF_Y); p.cmp(X10, X14); p.blt(".bi_n")
        p.ldrsw(X15, X13, INP_OFF_H); p.add(X14, X14, X15); p.cmp(X10, X14); p.bge(".bi_n")
        p.ldr(W0, X13, INP_OFF_SUBMIT); p.tst_imm(W0, 1); p.bne(".bi_sub")
        p.str(X12, STATE, ST_INP_FOCUS); p.b(".ev_redraw")
        p.label(".bi_sub")
        p.ldr(X0, STATE, ST_INP_FOCUS); p.cmp_imm(X0, 0); p.bge(".act_submit_form")
        p.sub_imm(X0, X12, 1); p.cmp_imm(X0, 0); p.csel(X0, XZR, X0, "lt"); p.b(".act_submit_form")
        p.label(".bi_n")
        p.add_imm(X12, X12, 1); p.b(".bi_l")
        p.label(".bi_unf")
        p.ldr(X0, STATE, ST_INP_FOCUS); p.cmp_imm(X0, 0); p.blt(".lk_chk")
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_INP_FOCUS); p.bl("render_frame"); p.bl("x11_present")
        p.label(".lk_chk")
        p.mov(X0, X21); p.mov(X1, X22); p.bl("_x11_hit_test_link"); p.cmp_imm(X0, 0); p.blt(".ev_pop")
        p.ldr(X1, STATE, ST_PTR_LINKS); p.add(X0, X1, X0, "lsl", 8); p.add_imm(X0, X0, LINK_OFF_HREF)
        p.ldrb(W2, X0, 0); p.cmp_imm(W2, ord("#")); p.bne(".lk_nav")
        p.add_imm(X0, X0, 1); p.bl("find_anchor_y"); p.cmp_imm(X0, 0); p.blt(".ev_pop")
        p.ldr(X1, STATE, ST_SCROLL_Y); p.sub(X0, X0, X1); p.bl("_x11_scroll_by"); p.b(".ev_pop")
        p.label(".lk_nav")
        p.ldr(X1, STATE, ST_PTR_SCRATCH); p.bl("resolve_url")
        p.mov_imm(X1, 1); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")

        # --- Native macOS KeyDown (10) ---
        p.label(".ev_key")
        msg0(X19, "keyCode"); p.mov(X20, X0)       # W20 = macOS keyCode
        msg0(X19, "mods");    p.mov(X21, X0)       # X21 = NSEventModifierFlags (Cmd=1<<20, Ctrl=1<<18)
        msg0(X19, "chars");   p.mov_imm(W24, 0)
        p.cbz(X0, ".k_nomod"); msg0(X0, "utf8"); p.cbz(X0, ".k_nomod"); p.ldrb(W24, X0, 0)
        p.label(".k_nomod")
        msg0(X19, "charsNoMod"); p.mov_imm(W25, 0)
        p.cbz(X0, ".k_disp"); msg0(X0, "utf8"); p.cbz(X0, ".k_disp"); p.ldrb(W25, X0, 0)

        p.label(".k_disp")
        # Global Cmd/Ctrl shortcuts (Cmd+Q quit, Cmd+L URL, Cmd+F Find, Cmd+R Reload)
        p.mov_imm(X9, 0x140000); p.tst(X21, X9); p.beq(".k_mode")
        p.cmp_imm(W25, ord("q")); p.beq(".quit_pop")
        p.cmp_imm(W25, ord("l")); p.beq(".act_focus_url")
        p.cmp_imm(W25, ord("f")); p.beq(".k_find_start")
        p.cmp_imm(W25, ord("r")); p.beq(".act_reload")
        p.cmp_imm(W25, ord("[")); p.beq(".act_back")

        p.label(".k_mode")
        p.ldr(X0, STATE, ST_URL_EDITING); p.cbnz(X0, ".k_url_ed")
        p.ldr(X0, STATE, ST_INP_FOCUS); p.cmp_imm(X0, 0); p.bge(".k_inp_ed")
        p.ldr(X0, STATE, ST_FIND_MODE); p.cmp_imm(X0, 1); p.beq(".k_fnd_ed")

        # Normal navigation keys
        p.cmp_imm(W20, 53);  p.beq(".k_esc")       # Esc
        p.cmp_imm(W20, 51);  p.beq(".act_back")    # BackSpace
        p.cmp_imm(W20, 123); p.beq(".act_back")    # Left
        p.cmp_imm(W20, 125); p.beq(".k_down")      # Down
        p.cmp_imm(W20, 126); p.beq(".k_up")        # Up
        p.cmp_imm(W20, 121); p.beq(".k_pgdn")      # PageDown
        p.cmp_imm(W20, 116); p.beq(".k_pgup")      # PageUp
        p.cmp_imm(W20, 115); p.beq(".k_home")      # Home
        p.cmp_imm(W20, 119); p.beq(".k_end")       # End
        p.cmp_imm(W24, ord("q")); p.beq(".quit_pop")
        p.cmp_imm(W24, ord("l")); p.beq(".act_focus_url")
        p.cmp_imm(W24, ord("/")); p.beq(".k_find_start")
        p.cmp_imm(W24, ord("n")); p.beq(".k_find_next")
        p.cmp_imm(W24, ord("u")); p.beq(".k_view_src")
        p.cmp_imm(W24, ord("c")); p.beq(".k_cert_info")
        p.cmp_imm(W24, ord("r")); p.beq(".act_reload")
        p.cmp_imm(W24, ord("j")); p.beq(".k_down")
        p.cmp_imm(W24, ord("k")); p.beq(".k_up")
        p.cmp_imm(W24, ord(" ")); p.beq(".k_pgdn")
        p.b(".ev_pop")

        p.label(".k_down"); p.mov_imm(X0, 48); p.bl("_x11_scroll_by"); p.b(".ev_pop")
        p.label(".k_up");   p.mov_imm(X0, -48); p.bl("_x11_scroll_by"); p.b(".ev_pop")
        p.label(".k_pgdn")
        p.ldr(X0, STATE, ST_WIN_H); p.sub_imm(X0, X0, CHROME_TOP_H + CHROME_BOT_H + 60)
        p.bl("_x11_scroll_by"); p.b(".ev_pop")
        p.label(".k_pgup")
        p.ldr(X0, STATE, ST_WIN_H); p.sub_imm(X0, X0, CHROME_TOP_H + CHROME_BOT_H + 60)
        p.neg(X0, X0); p.bl("_x11_scroll_by"); p.b(".ev_pop")
        p.label(".k_home"); p.mov_imm(X0, -999999); p.bl("_x11_scroll_by"); p.b(".ev_pop")
        p.label(".k_end");  p.mov_imm(X0, 999999);  p.bl("_x11_scroll_by"); p.b(".ev_pop")

        p.label(".k_cert_info")
        p.ldr(X0, STATE, ST_IS_HTTPS); p.cbz(X0, ".ev_pop")
        p.ldr(X0, STATE, ST_PTR_HTTP_BODY); p.adr(X1, s_chdr); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_HOST); p.bl("tls_format_info")
        p.adr(X1, s_cftr); p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_HTTP_BODY); p.sub(X0, X0, X1)
        p.str(X1, STATE, ST_HTTP_BODY_PTR); p.str(X0, STATE, ST_HTTP_BODY_LEN)
        p.str(XZR, STATE, ST_CONTENT_TYPE); p.str(XZR, STATE, ST_SCROLL_Y)
        p.bl("html_parse_and_layout"); p.b(".ev_redraw")

        p.label(".k_esc")
        p.ldr(X0, STATE, ST_FIND_MODE); p.cbz(X0, ".k_esc2")
        p.str(XZR, STATE, ST_FIND_MODE); p.b(".ev_redraw")
        p.label(".k_esc2")
        p.ldr(X0, STATE, ST_CONTENT_TYPE); p.cbz(X0, ".ev_pop")
        p.str(XZR, STATE, ST_CONTENT_TYPE); p.bl("html_parse_and_layout"); p.b(".ev_redraw")

        p.label(".k_find_start")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_FIND_MODE)
        p.str(XZR, STATE, ST_FIND_LEN); p.str(XZR, STATE, ST_FIND_MATCHES); p.str(XZR, STATE, ST_FIND_CUR)
        p.ldr(X0, STATE, ST_PTR_STATUS); p.strb(WZR, X0, FIND_Q_OFF); p.b(".ev_redraw")

        p.label(".k_find_next")
        p.ldr(X0, STATE, ST_FIND_MODE); p.cmp_imm(X0, 2); p.bne(".ev_pop")
        p.ldr(X1, STATE, ST_FIND_MATCHES); p.cbz(X1, ".ev_pop")
        p.ldr(X0, STATE, ST_FIND_CUR); p.add_imm(X0, X0, 1)
        p.cmp(X0, X1); p.csel(X0, XZR, X0, "hs")
        p.bl("_x11_find_jump"); p.b(".ev_redraw")

        p.label(".k_view_src")
        p.ldr(X0, STATE, ST_CONTENT_TYPE); p.eor_imm(X0, X0, 1); p.str(X0, STATE, ST_CONTENT_TYPE)
        p.bl("html_parse_and_layout"); p.b(".ev_redraw")

        # Edit modes: Find, URL, <input> (sharing .ed_mac with Backspace, Cmd+A/Ctrl+U clear, Cmd+V paste!)
        p.label(".k_fnd_ed")
        p.cmp_imm(W20, 53); p.bne(".kf_r")
        p.str(XZR, STATE, ST_FIND_MODE); p.b(".ev_redraw")
        p.label(".kf_r")
        p.cmp_imm(W20, 36); p.bne(".kf_e")
        p.mov_imm(X0, 2); p.str(X0, STATE, ST_FIND_MODE)
        p.mov_imm(X0, 0); p.bl("_x11_find_jump"); p.b(".ev_redraw")
        p.label(".kf_e")
        p.ldr(X22, STATE, ST_PTR_STATUS); p.add_imm(X22, X22, FIND_Q_OFF)
        p.add_imm(X23, STATE, ST_FIND_LEN); p.mov_imm(X12, 48); p.mov_imm(X13, 0); p.b(".ed_mac")

        p.label(".k_url_ed")
        p.cmp_imm(W20, 53); p.bne(".ku_r")
        p.str(XZR, STATE, ST_URL_EDITING); p.b(".ev_redraw")
        p.label(".ku_r")
        p.cmp_imm(W20, 36); p.bne(".ku_e")
        p.ldr(X0, STATE, ST_PTR_URL_INPUT); p.mov_imm(X1, 1); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")
        p.label(".ku_e")
        p.ldr(X22, STATE, ST_PTR_URL_INPUT); p.add_imm(X23, STATE, ST_URL_EDIT_LEN)
        p.mov_imm(X12, 1000); p.mov_imm(X13, 0); p.b(".ed_mac")

        p.label(".k_inp_ed")
        p.ldr(X22, STATE, ST_PTR_URL_INPUT); p.add_imm(X22, X22, FORM_INP_OFF); p.add(X22, X22, X0, "lsl", 8)
        p.cmp_imm(W20, 53); p.bne(".ki_r")
        p.mov_imm(X0, -1); p.str(X0, STATE, ST_INP_FOCUS); p.b(".ev_redraw")
        p.label(".ki_r")
        p.cmp_imm(W20, 36); p.bne(".ki_e")
        p.ldr(X0, STATE, ST_INP_FOCUS); p.b(".act_submit_form")
        p.label(".ki_e")
        p.add_imm(X23, X22, INP_OFF_VLEN); p.add_imm(X22, X22, INP_OFF_VAL)
        p.mov_imm(X12, 100); p.mov_imm(X13, 1)

        p.label(".ed_mac")
        p.cbz(X13, ".em_l64"); p.ldr(W9, X23, 0); p.b(".em_m")
        p.label(".em_l64"); p.ldr(X9, X23, 0)
        p.label(".em_m")
        p.mov_imm(X10, 0x140000); p.tst(X21, X10); p.beq(".em_bs")
        p.cmp_imm(W25, ord("a")); p.beq(".em_clr")
        p.cmp_imm(W25, ord("u")); p.beq(".em_clr")
        p.cmp_imm(W25, ord("v")); p.bne(".ev_pop")
        # Native macOS Cmd+V clipboard paste via NSPasteboard!
        p.str(X9, SP, 0); p.str(X12, SP, 8); p.str(X13, SP, 16)
        get_cls(c_nspb); msg0(X0, "genPb"); p.mov(X26, X0)
        get_cls(c_nsstr); msg1(X0, "strUtf8", lambda: p.adr(X2, s_pb_ut)); p.mov(X25, X0)
        msg1(X26, "strType", lambda: p.mov(X2, X25)); p.cbz(X0, ".ev_pop")
        msg0(X0, "utf8"); p.cbz(X0, ".ev_pop"); p.mov(X14, X0)
        p.ldr(X9, SP, 0); p.ldr(X12, SP, 8); p.ldr(X13, SP, 16)
        p.label(".em_pl")
        p.ldrb_post(W0, X14, 1); p.cmp_imm(W0, 32); p.blo(".em_st"); p.cmp_imm(W0, 126); p.bhi(".em_st")
        p.cmp(X9, X12); p.bhs(".em_st")
        p.strb_reg(W0, X22, X9); p.add_imm(X9, X9, 1); p.strb_reg(WZR, X22, X9); p.b(".em_pl")
        p.label(".em_clr")
        p.mov_imm(X9, 0); p.strb(WZR, X22, 0); p.b(".em_st")
        p.label(".em_bs")
        p.cmp_imm(W20, 51); p.bne(".em_ch")
        p.cbz(X9, ".ev_pop"); p.sub_imm(X9, X9, 1); p.strb_reg(WZR, X22, X9); p.b(".em_st")
        p.label(".em_ch")
        p.cmp_imm(W24, 32); p.blo(".ev_pop"); p.cmp_imm(W24, 126); p.bhi(".ev_pop")
        p.cmp(X9, X12); p.bhs(".ev_pop")
        p.strb_reg(W24, X22, X9); p.add_imm(X9, X9, 1); p.strb_reg(WZR, X22, X9)
        p.label(".em_st")
        p.cbz(X13, ".em_s64"); p.str(W9, X23, 0); p.b(".ev_redraw")
        p.label(".em_s64"); p.str(X9, X23, 0); p.b(".ev_redraw")

        # Submit HTML GET/POST form with full RFC 3986 %XX encoding
        p.label(".act_submit_form")
        p.ldr(X22, STATE, ST_PTR_URL_INPUT); p.add_imm(X22, X22, FORM_INP_OFF); p.add(X22, X22, X0, "lsl", 8)
        p.ldr(X23, STATE, ST_PTR_SCRATCH); p.add_imm(X23, X23, 0x400)
        p.add_imm(X0, X22, INP_OFF_ACTION); p.ldrb(W1, X0, 0); p.cbnz(W1, ".sf_r")
        p.mov(X0, X23); p.ldr(X1, STATE, ST_PTR_URL); p.bl("strcpy_end"); p.mov(X21, X0); p.b(".sf_p")
        p.label(".sf_r")
        p.mov(X1, X23); p.bl("resolve_url"); p.mov(X0, X23); p.bl("strlen"); p.add(X21, X23, X0)
        p.label(".sf_p")
        p.ldr(W0, X22, INP_OFF_SUBMIT); p.tst_imm(W0, 2); p.bne(".sf_po")
        p.mov_imm(W0, ord("?")); p.strb_post(W0, X21, 1); p.b(".sf_kv")
        p.label(".sf_po")
        p.ldr(X21, STATE, ST_PTR_SCRATCH); p.mov_imm(X9, 0xE800); p.add(X21, X21, X9); p.str(X21, STATE, ST_POST_PTR)
        p.label(".sf_kv")
        p.mov(X0, X21); p.add_imm(X1, X22, INP_OFF_NAME); p.bl("strcpy_end"); p.mov(X21, X0)
        p.mov_imm(W0, ord("=")); p.strb_post(W0, X21, 1)
        p.add_imm(X9, X22, INP_OFF_VAL); p.adr(X10, s_hex)
        p.label(".sf_e")
        p.ldrb_post(W0, X9, 1); p.cbz(W0, ".sf_g")
        p.cmp_imm(W0, ord(" ")); p.bne(".sf_c"); p.mov_imm(W0, ord("+")); p.b(".sf_w")
        p.label(".sf_c")
        for rc in b"&=+%#?/:":
            p.cmp_imm(W0, rc); p.beq(".sf_x")
        p.b(".sf_w")
        p.label(".sf_x")
        p.mov_imm(W1, ord("%")); p.strb_post(W1, X21, 1)
        p.lsr_imm(W1, W0, 4); p.ldrb_reg(W1, X10, X1); p.strb_post(W1, X21, 1)
        p.and_imm(W1, W0, 0xF); p.ldrb_reg(W1, X10, X1); p.strb_post(W1, X21, 1); p.b(".sf_e")
        p.label(".sf_w")
        p.strb_post(W0, X21, 1); p.b(".sf_e")
        p.label(".sf_g")
        p.strb(WZR, X21, 0)
        p.ldr(W0, X22, INP_OFF_SUBMIT); p.tst_imm(W0, 2); p.beq(".sf_nv")
        p.ldr(X1, STATE, ST_POST_PTR); p.sub(X0, X21, X1); p.str(X0, STATE, ST_POST_LEN)
        p.label(".sf_nv")
        p.mov(X0, X23); p.mov_imm(X1, 1); p.bl("navigate_to"); p.bl("x11_present"); p.b(".ev_pop")

        p.label(".ev_redraw")
        p.bl("render_frame"); p.bl("x11_present")
        p.label(".ev_pop")
        p.ldr(X0, SP, 32); p.call_import(g_apop)
        p.b(".ev_loop")

        p.label(".quit_pop")
        p.ldr(X0, SP, 32); p.call_import(g_apop)
        p.label(".quit")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)
