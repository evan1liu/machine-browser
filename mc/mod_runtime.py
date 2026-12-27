"""Core pure AArch64 machine-code runtime library (zero libc!).

Provides raw syscall wrappers, string/memory routines, decimal/hex formatting,
environment lookup, monotonic millisecond timing, and arena initialization.
"""

from __future__ import annotations
import struct
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, FP, LR, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, WZR,
)
from .program import Program
from .syscalls import (
    SYS_write, SYS_read, SYS_openat, SYS_close, SYS_mmap, SYS_exit_group,
    SYS_clock_gettime, SYS_getrandom, SYS_rt_sigaction,
    PROT_READ, PROT_WRITE, MAP_PRIVATE, MAP_ANONYMOUS, CLOCK_MONOTONIC,
    SIGPIPE, SIG_IGN,
)
from .state import (
    ARENA_SIZE, ARENA_SIZE_MAC,
    OFF_BUF_URL, OFF_BUF_HOST, OFF_BUF_PATH, OFF_BUF_TITLE, OFF_BUF_STATUS,
    OFF_BUF_URL_INPUT, OFF_BUF_SCRATCH, OFF_BUF_HISTORY, OFF_BUF_TLS,
    OFF_BUF_CSS_VARS, OFF_BUF_CSS_RULES, OFF_BUF_LINKS, OFF_BUF_DRAW_CMDS, OFF_BUF_TEXT_POOL,
    OFF_BUF_HTTP_RAW, OFF_BUF_HTTP_BODY, OFF_BUF_FB, OFF_BUF_IMG_POOL,
    OFF_BUF_FONT_VEC, OFF_BUF_GLYPH_CACHE, OFF_BUF_VEC_SCRATCH,
    OFF_BUF_FB_MAC, OFF_BUF_FONT_VEC_MAC, OFF_BUF_GLYPH_CACHE_MAC, OFF_BUF_VEC_SCRATCH_MAC,
    ST_ARGC, ST_ARGV, ST_ENVP, ST_START_MS, ST_WIN_W, ST_WIN_H,
    ST_PTR_URL, ST_PTR_HOST, ST_PTR_PATH, ST_PTR_TITLE, ST_PTR_STATUS,
    ST_PTR_URL_INPUT, ST_PTR_SCRATCH, ST_PTR_HISTORY, ST_PTR_TLS,
    ST_PTR_CSS_VARS, ST_PTR_CSS_RULES, ST_PTR_LINKS, ST_PTR_DRAW_CMDS, ST_PTR_TEXT_POOL,
    ST_PTR_HTTP_RAW, ST_PTR_HTTP_BODY, ST_PTR_FB, ST_PTR_IMG_POOL,
    ST_PTR_FONT_VEC, ST_PTR_GLYPH_CACHE, ST_PTR_VEC_SCRATCH,
    ST_HOVER_LINK, ST_HIST_POS, ST_PAGE_BG, ST_HTTP_CLEN,
    DEFAULT_WIN_W, DEFAULT_WIN_H,
)


def emit_runtime(p: Program, entry_fn: str = "browser_main") -> None:
    """Emit `_start` and all core libc-free runtime routines in raw AArch64 machine code."""

    is_mac = (p.target == "darwin")
    buf_table = [
        (ST_PTR_URL,         OFF_BUF_URL),
        (ST_PTR_HOST,        OFF_BUF_HOST),
        (ST_PTR_PATH,        OFF_BUF_PATH),
        (ST_PTR_TITLE,       OFF_BUF_TITLE),
        (ST_PTR_STATUS,      OFF_BUF_STATUS),
        (ST_PTR_URL_INPUT,   OFF_BUF_URL_INPUT),
        (ST_PTR_SCRATCH,     OFF_BUF_SCRATCH),
        (ST_PTR_HISTORY,     OFF_BUF_HISTORY),
        (ST_PTR_TLS,         OFF_BUF_TLS),
        (ST_PTR_CSS_VARS,    OFF_BUF_CSS_VARS),
        (ST_PTR_CSS_RULES,   OFF_BUF_CSS_RULES),
        (ST_PTR_LINKS,       OFF_BUF_LINKS),
        (ST_PTR_DRAW_CMDS,   OFF_BUF_DRAW_CMDS),
        (ST_PTR_TEXT_POOL,   OFF_BUF_TEXT_POOL),
        (ST_PTR_HTTP_RAW,    OFF_BUF_HTTP_RAW),
        (ST_PTR_HTTP_BODY,   OFF_BUF_HTTP_BODY),
        (ST_PTR_FB,          OFF_BUF_FB_MAC if is_mac else OFF_BUF_FB),
        (ST_PTR_IMG_POOL,    OFF_BUF_IMG_POOL),
        (ST_PTR_FONT_VEC,    OFF_BUF_FONT_VEC_MAC if is_mac else OFF_BUF_FONT_VEC),
        (ST_PTR_GLYPH_CACHE, OFF_BUF_GLYPH_CACHE_MAC if is_mac else OFF_BUF_GLYPH_CACHE),
        (ST_PTR_VEC_SCRATCH, OFF_BUF_VEC_SCRATCH_MAC if is_mac else OFF_BUF_VEC_SCRATCH),
    ]
    # Pack compactly on Linux as <HH (st_off, buf_off >> 9) = 88 B; <II on macOS (64 MB arena)
    buf_tbl_bytes = bytearray()
    for st_off, buf_off in buf_table:
        if is_mac:
            buf_tbl_bytes += struct.pack("<II", st_off, buf_off)
        else:
            assert (buf_off & 0x1FF) == 0 and (buf_off >> 9) <= 0xFFFF
            buf_tbl_bytes += struct.pack("<HH", st_off, buf_off >> 9)
    buf_tbl_bytes += struct.pack("<II" if is_mac else "<HH", 0, 0)
    lbl_buf_tbl = p.rodata(bytes(buf_tbl_bytes), align=4, name="arena_buf_tbl", dedup=False)

    # ------------------------------------------------------------------
    # _start: Linux ELF64 (stack) or Darwin Mach-O LC_MAIN (X0=argc, X1=argv, X2=envp)
    # ------------------------------------------------------------------
    with p.func("_start"):
        if is_mac:
            p.mov(X20, X0); p.mov(X21, X1); p.mov(X22, X2)
        else:
            p.mov(X19, SP)             # save initial stack pointer
            p.ldr(X20, X19, 0)         # X20 = argc
            p.add_imm(X21, X19, 8)     # X21 = argv
            # envp = argv + (argc + 1) * 8
            p.add_imm(X22, X20, 1)
            p.add(X22, X21, X22, "lsl", 3) # X22 = envp

            # Ignore SIGPIPE so closed sockets return -EPIPE instead of killing browser
            p.sub_imm(SP, SP, 32)
            p.mov_imm(X0, SIG_IGN)
            p.str(X0, SP, 0)           # sa_handler = SIG_IGN
            p.str(XZR, SP, 8)          # sa_flags = 0
            p.str(XZR, SP, 16)         # sa_restorer = 0
            p.str(XZR, SP, 24)         # sa_mask = 0
            p.mov_imm(X0, SIGPIPE)
            p.mov(X1, SP)
            p.mov_imm(X2, 0)
            p.mov_imm(X3, 8)
            p.syscall(SYS_rt_sigaction)
            p.add_imm(SP, SP, 32)

        # mmap(NULL, ARENA_SIZE, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0)
        p.mov_imm(X0, 0)
        p.mov_imm(X1, ARENA_SIZE_MAC if is_mac else ARENA_SIZE)
        p.mov_imm(X2, PROT_READ | PROT_WRITE)
        p.mov_imm(X3, 0x1002 if is_mac else (MAP_PRIVATE | MAP_ANONYMOUS))
        p.mov_imm(X4, -1)
        p.mov_imm(X5, 0)
        p.syscall(SYS_mmap)
        # Check for mmap error (unsigned >= -4095)
        p.cmn_imm(X0, 4095)
        p.blo(".mmap_ok")
        p.mov_imm(X0, 99)
        p.syscall(SYS_exit_group)

        p.label(".mmap_ok")
        p.mov(STATE, X0)               # Pin global state arena base in X28!

        # Populate header metadata
        p.str(X20, STATE, ST_ARGC)
        p.str(X21, STATE, ST_ARGV)
        p.str(X22, STATE, ST_ENVP)

        p.mov_imm(X0, DEFAULT_WIN_W)
        p.str(X0, STATE, ST_WIN_W)
        p.mov_imm(X0, DEFAULT_WIN_H)
        p.str(X0, STATE, ST_WIN_H)

        p.mov_imm(X0, -1)
        p.str(X0, STATE, ST_HOVER_LINK)
        p.str(X0, STATE, ST_HIST_POS)
        p.str(X0, STATE, ST_HTTP_CLEN)

        p.mov_imm(X0, 0x000F172A)      # Default dark slate page background
        p.str(X0, STATE, ST_PAGE_BG)

        # Table-driven initialization of all arena buffer pointers (compact!)
        p.adr(X0, lbl_buf_tbl)
        p.label(".bt_lp")
        if is_mac:
            p.ldr_post(W1, X0, 4); p.ldr_post(W2, X0, 4)
            p.cbz(W1, ".bt_dn")
            p.add(X3, STATE, X2)
        else:
            p.ldrh_post(W1, X0, 2); p.ldrh_post(W2, X0, 2)
            p.cbz(W1, ".bt_dn")
            p.add(X3, STATE, X2, "lsl", 9)
        p.str_reg(X3, STATE, X1)
        p.b(".bt_lp")
        p.label(".bt_dn")

        # Record startup monotonic timestamp (ms)
        p.bl("clock_ms")
        p.str(X0, STATE, ST_START_MS)

        # Call entry_fn(argc, argv)
        p.ldr(X0, STATE, ST_ARGC)
        p.ldr(X1, STATE, ST_ARGV)
        p.bl(entry_fn)

        # Exit with return code in X0
        p.syscall(SYS_exit_group)

    # ------------------------------------------------------------------
    # clock_ms() -> X0: monotonic/wall time in milliseconds
    # ------------------------------------------------------------------
    with p.func("clock_ms"):
        p.sub_imm(SP, SP, 16)
        if is_mac:
            p.mov(X0, SP); p.mov_imm(X1, 0); p.movz(X16, 116); p.svc(0x80)
            p.ldr(X0, SP, 0); p.ldr(W1, SP, 8); p.add_imm(SP, SP, 16)
            p.mov_imm(X2, 1000); p.mul(X0, X0, X2); p.udiv(X1, X1, X2)
        else:
            p.mov_imm(X0, CLOCK_MONOTONIC)
            p.mov(X1, SP)
            p.syscall(SYS_clock_gettime)
            p.ldr(X0, SP, 0)           # tv_sec
            p.ldr(X1, SP, 8)           # tv_nsec
            p.add_imm(SP, SP, 16)
            p.mov_imm(X2, 1000)
            p.mul(X0, X0, X2)
            p.mov_imm(X2, 1000000)
            p.udiv(X1, X1, X2)
        p.add(X0, X0, X1)
        p.ret()

    # ------------------------------------------------------------------
    # clock_us() -> X0: time in microseconds
    # ------------------------------------------------------------------
    with p.func("clock_us"):
        p.sub_imm(SP, SP, 16)
        if is_mac:
            p.mov(X0, SP); p.mov_imm(X1, 0); p.movz(X16, 116); p.svc(0x80)
            p.ldr(X0, SP, 0); p.ldr(W1, SP, 8); p.add_imm(SP, SP, 16)
            p.mov_imm(X2, 1000000); p.mul(X0, X0, X2)
        else:
            p.mov_imm(X0, CLOCK_MONOTONIC)
            p.mov(X1, SP)
            p.syscall(SYS_clock_gettime)
            p.ldr(X0, SP, 0)
            p.ldr(X1, SP, 8)
            p.add_imm(SP, SP, 16)
            p.mov_imm(X2, 1000000)
            p.mul(X0, X0, X2)
            p.mov_imm(X2, 1000)
            p.udiv(X1, X1, X2)
        p.add(X0, X0, X1)
        p.ret()

    # ------------------------------------------------------------------
    # write_all(fd=X0, buf=X1, len=X2) -> X0: total bytes written or <0
    # ------------------------------------------------------------------
    with p.func("write_all"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)  # fd
        p.mov(X20, X1)  # ptr
        p.mov(X21, X2)  # remaining
        p.mov_imm(X22, 0)  # total
        p.label(".loop")
        p.cbz(X21, ".done")
        p.mov(X0, X19)
        p.mov(X1, X20)
        p.mov(X2, X21)
        p.syscall(SYS_write)
        p.cmp_imm(X0, 0)
        p.bgt(".adv")
        p.cmp_imm(X0, -4)              # EINTR
        p.beq(".loop")
        p.b(".err")
        p.label(".adv")
        p.add(X20, X20, X0)
        p.sub(X21, X21, X0)
        p.add(X22, X22, X0)
        p.b(".loop")
        p.label(".done")
        p.mov(X0, X22)
        p.label(".err")
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # read_exact(fd=X0, buf=X1, len=X2) -> X0: 0 on success, -1 on EOF/error
    # ------------------------------------------------------------------
    with p.func("read_exact"):
        p.prologue([X19, X20, X21])
        p.mov(X19, X0)
        p.mov(X20, X1)
        p.mov(X21, X2)
        p.label(".loop")
        p.cbz(X21, ".ok")
        p.mov(X0, X19)
        p.mov(X1, X20)
        p.mov(X2, X21)
        p.syscall(SYS_read)
        p.cmp_imm(X0, 0)
        p.bgt(".adv")
        p.cmp_imm(X0, -4)              # EINTR
        p.beq(".loop")
        p.mov_imm(X0, -1)
        p.b(".out")
        p.label(".adv")
        p.add(X20, X20, X0)
        p.sub(X21, X21, X0)
        p.b(".loop")
        p.label(".ok")
        p.mov_imm(X0, 0)
        p.label(".out")
        p.epilogue([X19, X20, X21])

    # ------------------------------------------------------------------
    # write_cstr(fd=X0, s=X1)
    # ------------------------------------------------------------------
    with p.func("write_cstr"):
        p.prologue([X19, X20])
        p.mov(X19, X0)
        p.mov(X20, X1)
        p.mov(X0, X20)
        p.bl("strlen")
        p.mov(X2, X0)
        p.mov(X0, X19)
        p.mov(X1, X20)
        p.bl("write_all")
        p.epilogue([X19, X20])

    # ------------------------------------------------------------------
    # write_u64(fd=X0, val=X1)
    # ------------------------------------------------------------------
    with p.func("write_u64"):
        p.prologue([X19], stack_bytes=32)
        p.mov(X19, X0)
        p.mov(X0, SP)
        # X1 already has val
        p.bl("itoa_u64")
        p.mov(X2, X0)
        p.mov(X0, X19)
        p.mov(X1, SP)
        p.bl("write_all")
        p.epilogue([X19], stack_bytes=32)

    # ------------------------------------------------------------------
    # strlen(s=X0) -> X0: length
    # ------------------------------------------------------------------
    with p.func("strlen"):
        p.mov(X1, X0)
        p.label(".loop")
        p.ldrb_post(W2, X1, 1)
        p.cbnz(W2, ".loop")
        p.sub(X0, X1, X0)
        p.sub_imm(X0, X0, 1)
        p.ret()

    # ------------------------------------------------------------------
    # memcpy(dst=X0, src=X1, n=X2) -> X0: dst
    # ------------------------------------------------------------------
    with p.func("memcpy"):
        p.mov(X3, X0)
        # Fast 8-byte copy when n >= 8
        p.label(".qloop")
        p.cmp_imm(X2, 8)
        p.blo(".bloop")
        p.ldr_post(X4, X1, 8)
        p.str_post(X4, X3, 8)
        p.sub_imm(X2, X2, 8)
        p.b(".qloop")
        p.label(".bloop")
        p.cbz(X2, ".done")
        p.ldrb_post(W4, X1, 1)
        p.strb_post(W4, X3, 1)
        p.sub_imm(X2, X2, 1)
        p.b(".bloop")
        p.label(".done")
        p.ret()

    # ------------------------------------------------------------------
    # memset(dst=X0, byte=X1, n=X2) -> X0: dst
    # ------------------------------------------------------------------
    with p.func("memset"):
        p.mov(X3, X0)
        p.and_imm(X1, X1, 0xFF)
        # Replicate byte across 64-bit word: val * 0x0101010101010101
        p.mov_imm(X4, 0x0101010101010101)
        p.mul(X4, X1, X4)
        p.label(".qloop")
        p.cmp_imm(X2, 8)
        p.blo(".bloop")
        p.str_post(X4, X3, 8)
        p.sub_imm(X2, X2, 8)
        p.b(".qloop")
        p.label(".bloop")
        p.cbz(X2, ".done")
        p.strb_post(W1, X3, 1)
        p.sub_imm(X2, X2, 1)
        p.b(".bloop")
        p.label(".done")
        p.ret()

    # ------------------------------------------------------------------
    # memset32(dst=X0, u32_val=W1, count_pixels=X2) -> X0: dst
    # High-speed framebuffer clear / horizontal fill!
    # ------------------------------------------------------------------
    with p.func("memset32"):
        p.mov(X3, X0)
        # Pack two u32 pixels into X4 = (val << 32) | val
        p.mov(W4, W1)                  # zero-extends W1 to X4
        p.orr(X4, X4, X4, "lsl", 32)
        p.label(".qloop")
        p.cmp_imm(X2, 4)
        p.blo(".sloop")
        p.stp(X4, X4, X3, 0)
        p.add_imm(X3, X3, 16)
        p.sub_imm(X2, X2, 4)
        p.b(".qloop")
        p.label(".sloop")
        p.cbz(X2, ".done")
        p.str_post(W1, X3, 4)
        p.sub_imm(X2, X2, 1)
        p.b(".sloop")
        p.label(".done")
        p.ret()

    # ------------------------------------------------------------------
    # memcmp(a=X0, b=X1, n=X2) -> X0: 0 if equal, non-zero diff
    # ------------------------------------------------------------------
    with p.func("memcmp"):
        p.label(".loop")
        p.cbz(X2, ".eq")
        p.ldrb_post(W3, X0, 1)
        p.ldrb_post(W4, X1, 1)
        p.subs(W3, W3, W4)
        p.bne(".diff")
        p.sub_imm(X2, X2, 1)
        p.b(".loop")
        p.label(".eq")
        p.mov_imm(X0, 0)
        p.ret()
        p.label(".diff")
        p.sxtw(X0, X3)
        p.ret()

    # ------------------------------------------------------------------
    # strcmp(a=X0, b=X1) -> X0: 0 if equal, <0 or >0
    # ------------------------------------------------------------------
    with p.func("strcmp"):
        p.label(".loop")
        p.ldrb_post(W2, X0, 1)
        p.ldrb_post(W3, X1, 1)
        p.subs(W4, W2, W3)
        p.bne(".diff")
        p.cbnz(W2, ".loop")
        p.mov_imm(X0, 0)
        p.ret()
        p.label(".diff")
        p.sxtw(X0, X4)
        p.ret()

    # ------------------------------------------------------------------
    # strncmp(a=X0, b=X1, n=X2) -> X0: 0 if equal
    # ------------------------------------------------------------------
    with p.func("strncmp"):
        p.label(".loop")
        p.cbz(X2, ".eq")
        p.ldrb_post(W3, X0, 1)
        p.ldrb_post(W4, X1, 1)
        p.subs(W5, W3, W4)
        p.bne(".diff")
        p.cbz(W3, ".eq")
        p.sub_imm(X2, X2, 1)
        p.b(".loop")
        p.label(".eq")
        p.mov_imm(X0, 0)
        p.ret()
        p.label(".diff")
        p.sxtw(X0, X5)
        p.ret()

    # ------------------------------------------------------------------
    # strncasecmp(a=X0, b=X1, n=X2) -> X0: 0 if ASCII case-insensitive equal
    # ------------------------------------------------------------------
    with p.func("strncasecmp"):
        p.label(".loop")
        p.cbz(X2, ".eq")
        p.ldrb_post(W3, X0, 1)
        p.ldrb_post(W4, X1, 1)
        # lowercase W3 if 'A'..'Z'
        p.sub_imm(W5, W3, ord("A"))
        p.cmp_imm(W5, 25)
        p.bhi(".nc1")
        p.add_imm(W3, W3, 32)
        p.label(".nc1")
        # lowercase W4 if 'A'..'Z'
        p.sub_imm(W5, W4, ord("A"))
        p.cmp_imm(W5, 25)
        p.bhi(".nc2")
        p.add_imm(W4, W4, 32)
        p.label(".nc2")
        p.subs(W5, W3, W4)
        p.bne(".diff")
        p.cbz(W3, ".eq")
        p.sub_imm(X2, X2, 1)
        p.b(".loop")
        p.label(".eq")
        p.mov_imm(X0, 0)
        p.ret()
        p.label(".diff")
        p.sxtw(X0, X5)
        p.ret()

    # ------------------------------------------------------------------
    # memcasecmp(a=X0, b=X1, n=X2) -> X0: 0 if ASCII case-insensitive equal (ignores NUL)
    # ------------------------------------------------------------------
    with p.func("memcasecmp"):
        p.label(".loop")
        p.cbz(X2, ".eq")
        p.ldrb_post(W3, X0, 1)
        p.ldrb_post(W4, X1, 1)
        p.sub_imm(W5, W3, ord("A"))
        p.cmp_imm(W5, 25)
        p.bhi(".nc1")
        p.add_imm(W3, W3, 32)
        p.label(".nc1")
        p.sub_imm(W5, W4, ord("A"))
        p.cmp_imm(W5, 25)
        p.bhi(".nc2")
        p.add_imm(W4, W4, 32)
        p.label(".nc2")
        p.subs(W5, W3, W4)
        p.bne(".diff")
        p.sub_imm(X2, X2, 1)
        p.b(".loop")
        p.label(".eq")
        p.mov_imm(X0, 0)
        p.ret()
        p.label(".diff")
        p.sxtw(X0, X5)
        p.ret()

    # ------------------------------------------------------------------
    # strcpy(dst=X0, src=X1) -> X0: end ptr (points at NUL terminator)
    # ------------------------------------------------------------------
    with p.func("strcpy_end"):
        p.label(".loop")
        p.ldrb_post(W2, X1, 1)
        p.strb_post(W2, X0, 1)
        p.cbnz(W2, ".loop")
        p.sub_imm(X0, X0, 1)
        p.ret()

    # ------------------------------------------------------------------
    # itoa_u64(dst=X0, val=X1) -> X0: length written (NUL-terminated)
    # ------------------------------------------------------------------
    with p.func("itoa_u64"):
        p.mov(X2, X0)                  # start
        p.mov(X3, X0)                  # cur
        p.mov_imm(X4, 10)
        p.cbnz(X1, ".digits")
        p.mov_imm(W5, ord("0"))
        p.strb_post(W5, X3, 1)
        p.b(".term")
        p.label(".digits")
        p.cbz(X1, ".rev")
        p.udiv(X5, X1, X4)             # q = val / 10
        p.msub(X6, X5, X4, X1)         # r = val - q * 10
        p.add_imm(W6, W6, ord("0"))
        p.strb_post(W6, X3, 1)
        p.mov(X1, X5)
        p.b(".digits")
        p.label(".rev")
        # reverse bytes in [X2 .. X3-1]
        p.mov(X5, X2)
        p.sub_imm(X6, X3, 1)
        p.label(".rloop")
        p.cmp(X5, X6)
        p.bhs(".term")
        p.ldrb(W7, X5, 0)
        p.ldrb(W8, X6, 0)
        p.strb(W8, X5, 0)
        p.strb(W7, X6, 0)
        p.add_imm(X5, X5, 1)
        p.sub_imm(X6, X6, 1)
        p.b(".rloop")
        p.label(".term")
        p.strb(WZR, X3, 0)
        p.sub(X0, X3, X2)
        p.ret()

    # ------------------------------------------------------------------
    # atoi_u64(s=X0, len=X1) -> X0: parsed unsigned integer, X1: bytes consumed
    # If len == 0, parses until non-digit (NUL-terminated string).
    # ------------------------------------------------------------------
    with p.func("atoi_u64"):
        p.mov(X2, X0)                  # ptr
        p.mov(X3, X1)                  # max len (0 = unlimited)
        p.mov_imm(X0, 0)               # acc
        p.mov_imm(X4, 0)               # count
        p.mov_imm(X5, 10)
        p.label(".loop")
        p.cbz(X3, ".load")
        p.cmp(X4, X3)
        p.bhs(".done")
        p.label(".load")
        p.ldrb(W6, X2, 0)
        p.sub_imm(W7, W6, ord("0"))
        p.cmp_imm(W7, 9)
        p.bhi(".done")
        p.mul(X0, X0, X5)
        p.add(X0, X0, X7)              # W7 zero-extended into X7
        p.add_imm(X2, X2, 1)
        p.add_imm(X4, X4, 1)
        p.b(".loop")
        p.label(".done")
        p.mov(X1, X4)
        p.ret()

    # ------------------------------------------------------------------
    # parse_hex_u64(s=X0, max_len=X1) -> X0: parsed hex value, X1: digits consumed
    # ------------------------------------------------------------------
    with p.func("parse_hex_u64"):
        p.mov(X2, X0)
        p.mov(X3, X1)
        p.mov_imm(X0, 0)
        p.mov_imm(X4, 0)
        p.label(".loop")
        p.cbz(X3, ".load")
        p.cmp(X4, X3)
        p.bhs(".done")
        p.label(".load")
        p.ldrb(W6, X2, 0)
        # '0'..'9'
        p.sub_imm(W7, W6, ord("0"))
        p.cmp_imm(W7, 9)
        p.bls(".got")
        # 'a'..'f'
        p.sub_imm(W7, W6, ord("a"))
        p.cmp_imm(W7, 5)
        p.bhi(".try_up")
        p.add_imm(W7, W7, 10)
        p.b(".got")
        p.label(".try_up")
        p.sub_imm(W7, W6, ord("A"))
        p.cmp_imm(W7, 5)
        p.bhi(".done")
        p.add_imm(W7, W7, 10)
        p.label(".got")
        p.lsl_imm(X0, X0, 4)
        p.orr(X0, X0, X7)
        p.add_imm(X2, X2, 1)
        p.add_imm(X4, X4, 1)
        p.b(".loop")
        p.label(".done")
        p.mov(X1, X4)
        p.ret()

    # ------------------------------------------------------------------
    # getenv_val(name=X0) -> X0: ptr to value after '=', or 0 if not found
    # Name should NOT include '=' (e.g. "DISPLAY", "XAUTHORITY").
    # ------------------------------------------------------------------
    with p.func("getenv_val"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)                 # key name
        p.bl("strlen")
        p.mov(X20, X0)                 # key len
        p.ldr(X21, STATE, ST_ENVP)
        p.label(".loop")
        p.ldr_post(X22, X21, 8)
        p.cbz(X22, ".not_found")
        p.mov(X0, X22)
        p.mov(X1, X19)
        p.mov(X2, X20)
        p.bl("strncmp")
        p.cbnz(X0, ".loop")
        p.ldrb_reg(W0, X22, X20)
        p.cmp_imm(W0, ord("="))
        p.bne(".loop")
        p.add(X0, X22, X20)
        p.add_imm(X0, X0, 1)
        p.b(".done")
        p.label(".not_found")
        p.mov_imm(X0, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # getrandom_bytes(buf=X0, len=X1) -> X0: 0 on success
    # ------------------------------------------------------------------
    with p.func("getrandom_bytes"):
        if is_mac:
            p.movz(X16, 500); p.svc(0x80)  # Darwin SYS_getentropy(buf, len <= 256)
            p.mov_imm(X0, 0); p.ret()
        else:
            p.prologue([X19, X20])
            p.mov(X19, X0)
            p.mov(X20, X1)
            p.label(".loop")
            p.cbz(X20, ".ok")
            p.mov(X0, X19)
            p.mov(X1, X20)
            p.mov_imm(X2, 0)
            p.syscall(SYS_getrandom)
            p.cmp_imm(X0, 0)
            p.bgt(".adv")
            p.cmp_imm(X0, -4)
            p.beq(".loop")
            p.mov_imm(X0, -1)
            p.b(".out")
            p.label(".adv")
            p.add(X19, X19, X0)
            p.sub(X20, X20, X0)
            p.b(".loop")
            p.label(".ok")
            p.mov_imm(X0, 0)
            p.label(".out")
            p.epilogue([X19, X20])
