#!/usr/bin/env python3
"""Builds the standalone static AArch64 pure machine-code `./browser` executable."""

from __future__ import annotations
import os
import stat
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from mc.arch64 import X0, X1, X2, X19, X20, X21, X22, X23, STATE
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_net import emit_net
from mc.mod_html import emit_html_css
from mc.state import (
    ST_LOAD_MS, ST_HTTP_STATUS, ST_HTTP_BODY_PTR, ST_HTTP_BODY_LEN,
    ST_PTR_URL, ST_PTR_SCRATCH, ST_MODE,
    MODE_DUMP_HTTP, MODE_DUMP_LAYOUT,
)


def build_stage3_browser() -> tuple[bytes, dict, Program]:
    """Emit Stage 3 browser binary (ELF64 + DNS/TCP/HTTP + HTML5/CSS/Layout)."""
    p = Program()
    emit_runtime(p, entry_fn="browser_main")
    emit_net(p, has_tls=False)
    emit_html_css(p)

    s_banner    = p.cstr("AArch64 Pure Machine-Code Web Browser v0.3 (Stage 3: HTML5 + CSS + Box Layout)\n")
    s_usage     = p.cstr("Usage: ./browser [--dump-http | --dump-layout] <url> | --resolve <base> <href>\n")
    s_flg_http  = p.cstr("--dump-http")
    s_flg_lay   = p.cstr("--dump-layout")
    s_flg_res   = p.cstr("--resolve")
    s_hdr_stat  = p.cstr("STATUS: ")
    s_hdr_url   = p.cstr(" | URL: ")
    s_hdr_ms    = p.cstr(" | MS: ")
    s_hdr_bytes = p.cstr(" | BYTES: ")
    s_nl        = p.cstr("\n")
    s_err_pfx   = p.cstr("FETCH_ERROR: ")

    with p.func("browser_main"):
        p.prologue([X19, X20, X21, X22, X23])
        p.mov(X19, X0)                 # argc
        p.mov(X20, X1)                 # argv

        p.cmp_imm(X19, 2)
        p.bge(".has_args")
        p.mov_imm(X0, 1); p.adr(X1, s_banner); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_usage);  p.bl("write_cstr")
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".has_args")
        p.ldr(X21, X20, 8)             # argv[1]

        # --resolve <base> <href>
        p.mov(X0, X21); p.adr(X1, s_flg_res); p.bl("strcmp")
        p.cbnz(X0, ".chk_flags")
        p.cmp_imm(X19, 4); p.blt(".err_exit")
        p.ldr(X0, X20, 16); p.bl("parse_url")
        p.ldr(X0, X20, 24); p.ldr(X1, STATE, ST_PTR_SCRATCH); p.bl("resolve_url")
        p.mov(X1, X0); p.mov_imm(X0, 1); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_nl); p.bl("write_cstr")
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".chk_flags")
        p.mov_imm(X23, MODE_DUMP_LAYOUT)  # default mode in Stage 3
        p.mov(X22, X21)                   # url = argv[1]

        p.mov(X0, X21); p.adr(X1, s_flg_http); p.bl("strcmp")
        p.cbnz(X0, ".chk_lay")
        p.cmp_imm(X19, 3); p.blt(".err_exit")
        p.mov_imm(X23, MODE_DUMP_HTTP)
        p.ldr(X22, X20, 16)
        p.b(".do_fetch")

        p.label(".chk_lay")
        p.mov(X0, X21); p.adr(X1, s_flg_lay); p.bl("strcmp")
        p.cbnz(X0, ".do_fetch")
        p.cmp_imm(X19, 3); p.blt(".err_exit")
        p.mov_imm(X23, MODE_DUMP_LAYOUT)
        p.ldr(X22, X20, 16)

        p.label(".do_fetch")
        p.str(X23, STATE, ST_MODE)
        p.mov(X0, X22)
        p.bl("http_fetch")
        p.cmp_imm(X0, 0)
        p.bge(".fetch_ok")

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

        p.cmp_imm(X23, MODE_DUMP_HTTP)
        p.bne(".do_layout")
        p.mov_imm(X0, 1)
        p.ldr(X1, STATE, ST_HTTP_BODY_PTR)
        p.ldr(X2, STATE, ST_HTTP_BODY_LEN)
        p.bl("write_all")
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".do_layout")
        p.bl("html_parse_and_layout")
        p.mov_imm(X0, 1)
        p.bl("dump_layout_summary")
        p.mov_imm(X0, 0); p.b(".done")

        p.label(".err_exit")
        p.mov_imm(X0, 2)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23])

    elf, info = p.build(entry="_start", include_sections=True, include_symbols=True)
    return elf, info, p


def write_outputs(elf: bytes, info: dict, prog: Program, out_path: str | None = None) -> str:
    out_path = out_path or os.path.join(ROOT, "browser")
    with open(out_path, "wb") as f:
        f.write(elf)
    os.chmod(out_path, os.stat(out_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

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
    elf, info, prog = build_stage3_browser()
    write_outputs(elf, info, prog)
