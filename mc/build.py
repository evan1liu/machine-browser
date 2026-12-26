#!/usr/bin/env python3
"""Builds the standalone static AArch64 pure machine-code `./browser` executable."""

from __future__ import annotations
import os
import stat
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from mc.arch64 import X0, X1, X2, X19, X20, STATE
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.state import ST_START_MS


def build_stage1_browser() -> tuple[bytes, dict, Program]:
    """Emit the Stage 1 minimal verified browser binary."""
    p = Program()
    emit_runtime(p, entry_fn="browser_main")

    banner = p.cstr("AArch64 Pure Machine-Code Web Browser v0.1 (Stage 1: ELF64 + Raw Syscalls)\n")
    ms_lbl = p.cstr("Boot monotonic timestamp (ms): ")
    nl_lbl = p.cstr("\n")

    with p.func("browser_main"):
        p.prologue([X19, X20])
        p.mov(X19, X0)
        p.mov(X20, X1)

        p.mov_imm(X0, 1)
        p.adr(X1, banner)
        p.bl("write_cstr")

        p.mov_imm(X0, 1)
        p.adr(X1, ms_lbl)
        p.bl("write_cstr")

        p.mov_imm(X0, 1)
        p.ldr(X1, STATE, ST_START_MS)
        p.bl("write_u64")

        p.mov_imm(X0, 1)
        p.adr(X1, nl_lbl)
        p.bl("write_cstr")

        p.mov_imm(X0, 0)
        p.epilogue([X19, X20])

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
    elf, info, prog = build_stage1_browser()
    write_outputs(elf, info, prog)
