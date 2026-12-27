#!/usr/bin/env python3
"""Builds the standalone static AArch64 pure machine-code `./browser` executable."""

from __future__ import annotations
import os
import stat
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from mc.arch64 import X0, X1, X2, X3, X4, X6, X19, X20, X21, X22, X23, X24, W0, WZR, STATE
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_crypto import emit_crypto
from mc.mod_tls import emit_tls
from mc.syscalls import SYS_close
from mc.mod_net import emit_net
from mc.mod_img import emit_img
from mc.mod_js import emit_js
from mc.mod_html import emit_html_css
from mc.mod_render import emit_render
from mc.mod_x11 import emit_x11
from mc.mod_macos import emit_macos, MACOS_DYLIBS
from mc.state import (
    ST_LOAD_MS, ST_HTTP_STATUS, ST_HTTP_BODY_PTR, ST_HTTP_BODY_LEN,
    ST_PTR_URL, ST_PTR_SCRATCH, ST_MODE, ST_DUMP_PATH, ST_TLS_FORCE_AES,
    MODE_X11, MODE_DUMP_HTTP, MODE_DUMP_LAYOUT, MODE_DUMP_PPM,
)


def _assemble_browser(
    bin_size_val: int = 0, has_tls: bool = True, strip: bool = False, target: str = "linux"
) -> tuple[bytes, dict, Program]:
    p = Program(target=target)
    emit_runtime(p, entry_fn="browser_main")
    if has_tls:
        emit_crypto(p)
        emit_tls(p)
    emit_net(p, has_tls=has_tls, has_gzip=True)
    emit_img(p)
    emit_js(p)
    emit_html_css(p, has_img=True, has_js=True)
    emit_render(p, bin_size_val=bin_size_val)
    if target == "darwin":
        emit_x11(p, gui=False)
        emit_macos(p)
    else:
        emit_x11(p, gui=True)

    s_def_url   = p.cstr("about:home")
    s_flg_http  = p.cstr("--dump-http")
    s_flg_lay   = p.cstr("--dump-layout")
    s_flg_ppm   = p.cstr("--dump-ppm")
    s_flg_res   = p.cstr("--resolve")
    s_flg_tls   = p.cstr("--tls-info")
    s_flg_aes   = p.cstr("--tls-aes")
    s_flg_ver   = p.cstr("--version")
    s_flg_help  = p.cstr("--help")
    s_version   = p.cstr(
        "AArch64-MachineBrowser 1.0 (native arm64 Mach-O, pure ARMv8-A machine code, zero clang/ld/WebKit)\n"
        if target == "darwin"
        else "AArch64-MachineBrowser 1.0 (static ELF64, 0 shared libs, pure ARMv8-A machine code)\n"
    )
    s_usage     = p.cstr("AArch64 Pure Machine-Code Web Browser\nUsage: ./browser [--dump-ppm|--dump-layout|--dump-http|--tls-info|--resolve] [url]\n")
    s_ti_fail   = p.cstr("TLS_HANDSHAKE_FAILED\n")
    s_hdr_stat  = p.cstr("STATUS: ")
    s_hdr_url   = p.cstr(" | URL: ")
    s_hdr_ms    = p.cstr(" | MS: ")
    s_hdr_bytes = p.cstr(" | BYTES: ")
    s_nl        = p.cstr("\n")
    s_err_pfx   = p.cstr("FETCH_ERROR: ")
    s_x11_err   = p.cstr("X11_ERROR: could not connect to DISPLAY\n")

    with p.func("_bm_wr2"):
        p.mov_imm(X0, 2); p.b("write_cstr")

    with p.func("_bm_wu2"):
        p.mov_imm(X0, 2); p.b("write_u64")

    with p.func("browser_main"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0)                 # argc
        p.mov(X20, X1)                 # argv
        p.mov_imm(X23, MODE_X11)       # default mode: real graphical X11 window!
        p.adr(X22, s_def_url)          # default url

        p.cmp_imm(X19, 2)
        p.blt(".run_x11")

        # Skip macOS LaunchServices `-psn_...` argument when double-clicked as .app bundle!
        if target == "darwin":
            p.ldr(X21, X20, 8)
            p.ldrb(W0, X21, 0); p.cmp_imm(W0, ord("-")); p.bne(".chk_aes_arg")
            p.ldrb(W0, X21, 1); p.cmp_imm(W0, ord("p")); p.bne(".chk_aes_arg")
            p.b(".run_x11")
            p.label(".chk_aes_arg")

        # Optional composable --tls-aes modifier before any command/URL!
        p.ldr(X21, X20, 8)
        p.mov(X0, X21); p.adr(X1, s_flg_aes); p.bl("strcmp")
        p.cbnz(X0, ".parse_args")
        p.mov_imm(X0, 1); p.str(X0, STATE, ST_TLS_FORCE_AES)
        p.add_imm(X20, X20, 8); p.sub_imm(X19, X19, 1)
        p.cmp_imm(X19, 2); p.blt(".run_x11")
        p.ldr(X21, X20, 8)

        p.label(".parse_args")

        # --help
        p.mov(X0, X21); p.adr(X1, s_flg_help); p.bl("strcmp")
        p.cbnz(X0, ".chk_ver")
        p.mov_imm(X0, 1); p.adr(X1, s_usage); p.bl("write_cstr")
        p.mov_imm(X0, 0); p.b(".done")

        # --version
        p.label(".chk_ver")
        p.mov(X0, X21); p.adr(X1, s_flg_ver); p.bl("strcmp")
        p.cbnz(X0, ".chk_res")
        p.mov_imm(X0, 1); p.adr(X1, s_version); p.bl("write_cstr")
        p.mov_imm(X0, 0); p.b(".done")

        # --resolve <base> <href>
        p.label(".chk_res")
        p.mov(X0, X21); p.adr(X1, s_flg_res); p.bl("strcmp")
        p.cbnz(X0, ".chk_tlsinfo")
        p.cmp_imm(X19, 4); p.blt(".err_exit")
        p.ldr(X0, X20, 16); p.bl("parse_url")
        p.ldr(X0, X20, 24); p.ldr(X1, STATE, ST_PTR_SCRATCH); p.bl("resolve_url")
        p.mov(X1, X0); p.mov_imm(X0, 1); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_nl); p.bl("write_cstr")
        p.mov_imm(X0, 0); p.b(".done")

        # --tls-info <host>
        p.label(".chk_tlsinfo")
        p.mov(X0, X21); p.adr(X1, s_flg_tls); p.bl("strcmp")
        p.cbnz(X0, ".chk_http")
        p.cmp_imm(X19, 3); p.blt(".err_exit")
        p.ldr(X22, X20, 16)            # host
        p.mov(X0, X22); p.bl("dns_resolve")
        p.cbz(X0, ".ti_err")
        p.mov_imm(X1, 443); p.bl("tcp_connect")
        p.cmp_imm(X0, 0); p.blt(".ti_err")
        p.mov(X23, X0)                 # fd
        p.mov(X1, X22); p.bl("tls_handshake")
        p.cmp_imm(X0, 0); p.blt(".ti_err_cl")
        p.bl("tls_close")
        p.mov(X0, X23); p.syscall(SYS_close)
        p.ldr(X0, STATE, ST_PTR_SCRATCH); p.mov(X1, X22); p.bl("tls_format_info")
        p.mov_imm(X0, 1); p.ldr(X1, STATE, ST_PTR_SCRATCH); p.bl("write_cstr")
        p.mov_imm(X0, 0); p.b(".done")
        p.label(".ti_err_cl")
        p.mov(X0, X23); p.syscall(SYS_close)
        p.label(".ti_err")
        p.adr(X1, s_ti_fail); p.bl("_bm_wr2")
        p.mov_imm(X0, 1); p.b(".done")

        # --dump-http <url>
        p.label(".chk_http")
        p.mov(X0, X21); p.adr(X1, s_flg_http); p.bl("strcmp")
        p.cbnz(X0, ".chk_lay")
        p.cmp_imm(X19, 3); p.blt(".err_exit")
        p.mov_imm(X23, MODE_DUMP_HTTP)
        p.ldr(X22, X20, 16)
        p.b(".run_cli")

        # --dump-layout <url>
        p.label(".chk_lay")
        p.mov(X0, X21); p.adr(X1, s_flg_lay); p.bl("strcmp")
        p.cbnz(X0, ".chk_ppm")
        p.cmp_imm(X19, 3); p.blt(".err_exit")
        p.mov_imm(X23, MODE_DUMP_LAYOUT)
        p.ldr(X22, X20, 16)
        p.b(".run_cli")

        # --dump-ppm <out.ppm> <url>
        p.label(".chk_ppm")
        p.mov(X0, X21); p.adr(X1, s_flg_ppm); p.bl("strcmp")
        p.cbnz(X0, ".url_for_x11")
        p.cmp_imm(X19, 4); p.blt(".err_exit")
        p.mov_imm(X23, MODE_DUMP_PPM)
        p.ldr(X24, X20, 16)            # out.ppm path
        p.str(X24, STATE, ST_DUMP_PATH)
        p.ldr(X22, X20, 24)            # url
        p.b(".run_cli")

        # Bare URL argument -> open live X11 window on that URL!
        p.label(".url_for_x11")
        p.mov(X22, X21)

        # ---- Interactive Raw X11 GUI Mode ----
        p.label(".run_x11")
        p.str(X23, STATE, ST_MODE)
        p.bl("x11_connect_and_open")
        p.cmp_imm(X0, 0); p.bge(".x11_ok")
        p.adr(X1, s_x11_err); p.bl("_bm_wr2")
        p.mov_imm(X0, 1); p.b(".done")

        p.label(".x11_ok")
        p.mov(X0, X22)
        p.mov_imm(X1, 1)               # push initial page to history
        p.bl("navigate_to")
        p.bl("x11_event_loop")
        p.mov_imm(X0, 0); p.b(".done")

        # ---- Headless CLI Modes (--dump-http, --dump-layout, --dump-ppm) ----
        p.label(".run_cli")
        p.str(X23, STATE, ST_MODE)
        p.mov(X0, X22)
        p.bl("http_fetch")
        p.cmp_imm(X0, 0); p.bge(".fetch_ok")
        p.mov(X21, X0)
        p.adr(X1, s_err_pfx); p.bl("_bm_wr2")
        p.neg(X1, X21); p.bl("_bm_wu2")
        p.adr(X1, s_nl); p.bl("_bm_wr2")
        p.mov_imm(X0, 1); p.b(".done")

        p.label(".fetch_ok")
        p.adr(X1, s_hdr_stat);  p.bl("_bm_wr2")
        p.ldr(X1, STATE, ST_HTTP_STATUS); p.bl("_bm_wu2")
        p.adr(X1, s_hdr_url);   p.bl("_bm_wr2")
        p.ldr(X1, STATE, ST_PTR_URL); p.bl("_bm_wr2")
        p.adr(X1, s_hdr_ms);    p.bl("_bm_wr2")
        p.ldr(X1, STATE, ST_LOAD_MS); p.bl("_bm_wu2")
        p.adr(X1, s_hdr_bytes); p.bl("_bm_wr2")
        p.ldr(X1, STATE, ST_HTTP_BODY_LEN); p.bl("_bm_wu2")
        p.adr(X1, s_nl);        p.bl("_bm_wr2")

        p.cmp_imm(X23, MODE_DUMP_HTTP); p.bne(".cli_layout")
        p.mov_imm(X0, 1)
        p.ldr(X1, STATE, ST_HTTP_BODY_PTR)
        p.ldr(X2, STATE, ST_HTTP_BODY_LEN)
        p.bl("write_all")
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".cli_layout")
        p.bl("html_parse_and_layout")
        p.cmp_imm(X23, MODE_DUMP_PPM); p.beq(".cli_ppm")
        p.mov_imm(X0, 1)
        p.bl("dump_layout_summary")
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".cli_ppm")
        p.bl("render_frame")
        p.ldr(X0, STATE, ST_DUMP_PATH)
        p.bl("dump_ppm")
        p.cmp_imm(X0, 0)
        p.cset(X0, "ne")
        p.b(".done")

        p.label(".err_exit")
        p.mov_imm(X0, 2)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    if target == "darwin":
        elf, info = p.build_macho64(entry="_start", dylibs=MACOS_DYLIBS)
    else:
        elf, info = p.build(entry="_start", include_sections=not strip, include_symbols=not strip)
    return elf, info, p


def build_browser(has_tls: bool = True, strip: bool = False, target: str = "linux") -> tuple[bytes, dict, Program]:
    """Two-pass build so the status bar displays the exact final binary byte count."""
    elf1, info1, _ = _assemble_browser(bin_size_val=0x12345, has_tls=has_tls, strip=strip, target=target)
    # Use exact size from pass 1; iterate until fixed point (at most 2 passes)
    size = len(elf1)
    for _ in range(3):
        elf, info, prog = _assemble_browser(bin_size_val=size, has_tls=has_tls, strip=strip, target=target)
        if len(elf) == size:
            return elf, info, prog
        size = len(elf)
    return elf, info, prog


def write_outputs(elf: bytes, info: dict, prog: Program, out_path: str | None = None) -> str:
    is_default = out_path is None
    out_path = out_path or os.path.join(ROOT, "browser")
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(elf)
    os.chmod(tmp_path, os.stat(tmp_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    os.replace(tmp_path, out_path)

    if is_default:
        manifest_path = os.path.join(ROOT, "browser.manifest.txt")
        with open(manifest_path, "w") as f:
            f.write(prog.format_hex_manifest(info))

    print(
        f"Emitted {out_path}: {info['total_size']} bytes "
        f"(.text={info['text_size']}B / {info['instruction_count']} insns, "
        f".rodata={info['rodata_size']}B, funcs={info['function_count']})"
    )
    return out_path


if __name__ == "__main__":
    strip_mode = "--strip" in sys.argv
    mac_mode = "--macos" in sys.argv
    if mac_mode:
        elf, info, prog = build_browser(has_tls=True, target="darwin")
        write_outputs(elf, info, prog, out_path=os.path.join(ROOT, "browser-macos"))
    else:
        out_p = os.path.join(ROOT, "browser.stripped") if strip_mode else None
        elf, info, prog = build_browser(has_tls=True, strip=strip_mode)
        write_outputs(elf, info, prog, out_path=out_p)
