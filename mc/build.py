#!/usr/bin/env python3
"""Builds the standalone static AArch64 pure machine-code `./browser` executable."""

from __future__ import annotations
import os
import stat
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from mc.arch64 import X0, X1, X2, X3, X4, X6, X19, X20, X21, X22, X23, X24, W5, W6, W9, W10, WZR, STATE
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_crypto import emit_crypto
from mc.mod_tls import (
    emit_tls, TLS_CIPHER, TLS_CERT_LEN, TLS_HS_MS, TLS_CERT_ISSUER, TLS_CERT_SUBJ, TLS_CERT_SAN,
    TLS_CERT_VERIFIED, TLS_CERT_SAN_CNT, TLS_CERT_FP,
)
from mc.syscalls import SYS_close
from mc.mod_net import emit_net
from mc.mod_img import emit_img
from mc.mod_js import emit_js
from mc.mod_html import emit_html_css
from mc.mod_render import emit_render
from mc.mod_x11 import emit_x11
from mc.state import (
    ST_LOAD_MS, ST_HTTP_STATUS, ST_HTTP_BODY_PTR, ST_HTTP_BODY_LEN,
    ST_PTR_URL, ST_PTR_SCRATCH, ST_PTR_TLS, ST_MODE, ST_DUMP_PATH, ST_TLS_FORCE_AES,
    MODE_X11, MODE_DUMP_HTTP, MODE_DUMP_LAYOUT, MODE_DUMP_PPM,
)


def _assemble_browser(
    bin_size_val: int = 0, has_tls: bool = True, strip: bool = False
) -> tuple[bytes, dict, Program]:
    p = Program()
    emit_runtime(p, entry_fn="browser_main")
    if has_tls:
        emit_crypto(p)
        emit_tls(p)
    emit_net(p, has_tls=has_tls, has_gzip=True)
    emit_img(p)
    emit_js(p)
    emit_html_css(p, has_img=True, has_js=True)
    emit_render(p, bin_size_val=bin_size_val)
    emit_x11(p)

    s_def_url   = p.cstr("about:home")
    s_flg_http  = p.cstr("--dump-http")
    s_flg_lay   = p.cstr("--dump-layout")
    s_flg_ppm   = p.cstr("--dump-ppm")
    s_flg_res   = p.cstr("--resolve")
    s_flg_tls   = p.cstr("--tls-info")
    s_flg_aes   = p.cstr("--tls-aes")
    s_flg_ver   = p.cstr("--version")
    s_flg_help  = p.cstr("--help")
    s_version   = p.cstr("AArch64-MachineBrowser 1.0 (static ELF64, 0 shared libs, pure ARMv8-A machine code)\n")
    s_usage     = p.cstr(
        "AArch64 Pure Machine-Code Web Browser (Zero libc/OpenSSL/Xlib)\n"
        "Usage:\n"
        "  ./browser [url]                    Interactive X11 GUI (default: about:home)\n"
        "  ./browser --dump-ppm <f> <url>     Render page + chrome to PPM\n"
        "  ./browser --dump-layout <url>      Dump HTML5/CSS layout & links\n"
        "  ./browser --dump-http <url>        Fetch HTTP/HTTPS body to stdout\n"
        "  ./browser [--tls-aes] --tls-info <h> TLS 1.3 handshake & X.509 cert\n"
        "  ./browser --resolve <base> <href>  Resolve relative URL\n"
        "  ./browser --version                Print version\n"
    )
    s_ti_hdr    = p.cstr("TLS 1.3 Pure AArch64 Handshake: OK\nCipher:    ")
    s_ti_c_ch   = p.cstr("TLS_CHACHA20_POLY1305_SHA256 (0x1303)")
    s_ti_c_aes  = p.cstr("TLS_AES_128_GCM_SHA256 (0x1301)")
    s_ti_kx     = p.cstr("\nKeyExch:   X25519 (Curve25519 RFC 7748)\nHost:      ")
    s_ti_ms     = p.cstr("\nHandshake: ")
    s_ti_ms_u   = p.cstr(" ms\nLeafCert:  ")
    s_ti_der    = p.cstr(" bytes DER\nIssuerCN:  ")
    s_ti_subj   = p.cstr("\nSubjCN:    ")
    s_ti_san    = p.cstr("\nSAN DNS:   ")
    s_ti_scnt   = p.cstr("\nSAN Count: ")
    s_ti_ver    = p.cstr("\nHostname:  ")
    s_ti_vok    = p.cstr("VERIFIED (RFC 6125)")
    s_ti_vbad   = p.cstr("MISMATCH")
    s_ti_fp     = p.cstr("\nSHA-256:   ")
    s_hex_up    = p.cstr("0123456789ABCDEF")
    s_ti_fail   = p.cstr("TLS_HANDSHAKE_FAILED\n")
    s_hdr_stat  = p.cstr("STATUS: ")
    s_hdr_url   = p.cstr(" | URL: ")
    s_hdr_ms    = p.cstr(" | MS: ")
    s_hdr_bytes = p.cstr(" | BYTES: ")
    s_nl        = p.cstr("\n")
    s_err_pfx   = p.cstr("FETCH_ERROR: ")
    s_x11_err   = p.cstr("X11_ERROR: could not connect to DISPLAY\n")

    with p.func("browser_main"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0)                 # argc
        p.mov(X20, X1)                 # argv
        p.mov_imm(X23, MODE_X11)       # default mode: real graphical X11 window!
        p.adr(X22, s_def_url)          # default url

        p.cmp_imm(X19, 2)
        p.blt(".run_x11")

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
        p.ldr(X24, STATE, ST_PTR_TLS)
        p.mov_imm(X0, 1); p.adr(X1, s_ti_hdr);  p.bl("write_cstr")
        p.ldr(W9, X24, TLS_CIPHER); p.mov_imm(W10, 0x1301)
        p.adr(X2, s_ti_c_aes); p.adr(X0, s_ti_c_ch); p.cmp(W9, W10); p.csel(X1, X2, X0, "eq")
        p.mov_imm(X0, 1); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_kx);   p.bl("write_cstr")
        p.mov_imm(X0, 1); p.mov(X1, X22);       p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_ms);   p.bl("write_cstr")
        p.mov_imm(X0, 1); p.ldr(X1, X24, TLS_HS_MS); p.bl("write_u64")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_ms_u); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.ldr(X1, X24, TLS_CERT_LEN); p.bl("write_u64")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_der);  p.bl("write_cstr")
        p.mov_imm(X1, TLS_CERT_ISSUER); p.add(X1, X24, X1); p.mov_imm(X0, 1); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_subj); p.bl("write_cstr")
        p.mov_imm(X1, TLS_CERT_SUBJ); p.add(X1, X24, X1); p.mov_imm(X0, 1); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_san);  p.bl("write_cstr")
        p.mov_imm(X1, TLS_CERT_SAN); p.add(X1, X24, X1); p.mov_imm(X0, 1); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_scnt); p.bl("write_cstr")
        p.mov_imm(X1, TLS_CERT_SAN_CNT); p.add(X1, X24, X1); p.ldr(X1, X1, 0); p.mov_imm(X0, 1); p.bl("write_u64")
        p.mov_imm(X0, 1); p.adr(X1, s_ti_ver);  p.bl("write_cstr")
        p.mov_imm(X1, TLS_CERT_VERIFIED); p.add(X1, X24, X1); p.ldr(X1, X1, 0)
        p.adr(X2, s_ti_vok); p.adr(X0, s_ti_vbad); p.cmp_imm(X1, 0); p.csel(X1, X2, X0, "ne")
        p.mov_imm(X0, 1); p.bl("write_cstr")
        # Format 32-byte X.509 leaf SHA-256 fingerprint as uppercase AA:BB:... hex!
        p.mov_imm(X0, 1); p.adr(X1, s_ti_fp);   p.bl("write_cstr")
        p.mov_imm(X1, TLS_CERT_FP); p.add(X1, X24, X1)
        p.ldr(X2, STATE, ST_PTR_SCRATCH)
        p.adr(X3, s_hex_up)
        p.mov_imm(X4, 0)
        p.label(".fp_hex")
        p.cmp_imm(X4, 32); p.bhs(".fp_done")
        p.ldrb_reg(W5, X1, X4)
        p.lsr_imm(W6, W5, 4); p.ldrb_reg(W6, X3, X6); p.strb_post(W6, X2, 1)
        p.and_imm(W6, W5, 0xF); p.ldrb_reg(W6, X3, X6); p.strb_post(W6, X2, 1)
        p.cmp_imm(X4, 31); p.beq(".fp_nocol")
        p.mov_imm(W6, ord(":")); p.strb_post(W6, X2, 1)
        p.label(".fp_nocol")
        p.add_imm(X4, X4, 1); p.b(".fp_hex")
        p.label(".fp_done")
        p.strb(WZR, X2, 0)
        p.mov_imm(X0, 1); p.ldr(X1, STATE, ST_PTR_SCRATCH); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_nl);      p.bl("write_cstr")
        p.mov_imm(X0, 0); p.b(".done")
        p.label(".ti_err_cl")
        p.mov(X0, X23); p.syscall(SYS_close)
        p.label(".ti_err")
        p.mov_imm(X0, 2); p.adr(X1, s_ti_fail); p.bl("write_cstr")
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
        p.mov_imm(X0, 2); p.adr(X1, s_x11_err); p.bl("write_cstr")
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
        p.mov_imm(X0, 2); p.adr(X1, s_err_pfx); p.bl("write_cstr")
        p.neg(X1, X21); p.mov_imm(X0, 2); p.bl("write_u64")
        p.mov_imm(X0, 2); p.adr(X1, s_nl); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.b(".done")

        p.label(".fetch_ok")
        p.mov_imm(X0, 2); p.adr(X1, s_hdr_stat);  p.bl("write_cstr")
        p.mov_imm(X0, 2); p.ldr(X1, STATE, ST_HTTP_STATUS); p.bl("write_u64")
        p.mov_imm(X0, 2); p.adr(X1, s_hdr_url);   p.bl("write_cstr")
        p.mov_imm(X0, 2); p.ldr(X1, STATE, ST_PTR_URL); p.bl("write_cstr")
        p.mov_imm(X0, 2); p.adr(X1, s_hdr_ms);    p.bl("write_cstr")
        p.mov_imm(X0, 2); p.ldr(X1, STATE, ST_LOAD_MS); p.bl("write_u64")
        p.mov_imm(X0, 2); p.adr(X1, s_hdr_bytes); p.bl("write_cstr")
        p.mov_imm(X0, 2); p.ldr(X1, STATE, ST_HTTP_BODY_LEN); p.bl("write_u64")
        p.mov_imm(X0, 2); p.adr(X1, s_nl);        p.bl("write_cstr")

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

    elf, info = p.build(entry="_start", include_sections=not strip, include_symbols=not strip)
    return elf, info, p


def build_browser(has_tls: bool = True, strip: bool = False) -> tuple[bytes, dict, Program]:
    """Two-pass build so the status bar displays the exact final ELF64 byte count."""
    elf1, info1, _ = _assemble_browser(bin_size_val=0x12345, has_tls=has_tls, strip=strip)
    # Use exact size from pass 1; iterate until fixed point (at most 2 passes)
    size = len(elf1)
    for _ in range(3):
        elf, info, prog = _assemble_browser(bin_size_val=size, has_tls=has_tls, strip=strip)
        if len(elf) == size:
            return elf, info, prog
        size = len(elf)
    return elf, info, prog


def write_outputs(elf: bytes, info: dict, prog: Program, out_path: str | None = None) -> str:
    is_default = out_path is None
    out_path = out_path or os.path.join(ROOT, "browser")
    with open(out_path, "wb") as f:
        f.write(elf)
    os.chmod(out_path, os.stat(out_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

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
    out_p = os.path.join(ROOT, "browser.stripped") if strip_mode else None
    elf, info, prog = build_browser(has_tls=True, strip=strip_mode)
    write_outputs(elf, info, prog, out_path=out_p)
