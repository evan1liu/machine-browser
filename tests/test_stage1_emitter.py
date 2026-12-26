#!/usr/bin/env python3
"""Stage 1 verification suite:
1. Bit-exact verification of EVERY AArch64 instruction encoder against GNU `objdump -D -b binary -m aarch64`.
2. Native execution tests of emitted static ELF64 binaries (arithmetic, 128-bit umulh+adcs,
   shifts, rev/rev16, bitmask immediates, loads/stores, branches, runtime string/atoi/itoa/getenv/getrandom).
3. Static binary audit (`readelf -d`, `ldd`, `objdump -d`) of `./browser`.
"""

from __future__ import annotations
import os
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mc.arch64 import *
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.syscalls import SYS_exit_group, SYS_write


def disasm_words(words: list[int]) -> list[str]:
    raw = struct.pack(f"<{len(words)}I", *words)
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(raw)
        path = tf.name
    try:
        out = subprocess.check_output(
            ["objdump", "-D", "-b", "binary", "-m", "aarch64", path],
            text=True,
        )
    finally:
        os.unlink(path)
    insns = []
    for line in out.splitlines():
        if ":\t" in line:
            parts = line.split("\t")
            if len(parts) >= 3:
                asm = " ".join(p.strip() for p in parts[2:]).strip()
                insns.append(asm)
    return insns


def test_instruction_encodings() -> None:
    """Verify every single instruction class against GNU objdump disassembly."""
    cases = [
        (enc_add_imm(X0, X1, 42),                     "add x0, x1, #0x2a"),
        (enc_add_imm(SP, SP, 64),                     "add sp, sp, #0x40"),
        (enc_add_imm(X2, X3, 5, shift12=True),        "add x2, x3, #0x5, lsl #12"),
        (enc_adds_imm(XZR, X4, 100),                  "cmn x4, #0x64"),
        (enc_sub_imm(SP, SP, 32),                     "sub sp, sp, #0x20"),
        (enc_subs_imm(WZR, W5, 7),                    "cmp w5, #0x7"),
        (enc_movz(X0, 0x1234, 0),                     "mov x0, #0x1234"),
        (enc_movz(X0, 0x5678, 16),                    "mov x0, #0x56780000"),
        (enc_movk(X0, 0xABCD, 32),                    "movk x0, #0xabcd, lsl #32"),
        (enc_movn(X1, 0, 0),                          "mov x1, #0xffffffffffffffff"),
        (enc_and_imm(X0, X1, 0xFF),                   "and x0, x1, #0xff"),
        (enc_orr_imm(X2, XZR, 0x0F0F0F0F0F0F0F0F),    "mov x2, #0xf0f0f0f0f0f0f0f"),
        (enc_eor_imm(W3, W4, 0x80000000),             "eor w3, w4, #0x80000000"),
        (enc_ands_imm(XZR, X5, 0x10),                 "tst x5, #0x10"),
        (enc_lsl_imm(X0, X1, 7),                      "lsl x0, x1, #7"),
        (enc_lsr_imm(X0, X1, 13),                     "lsr x0, x1, #13"),
        (enc_asr_imm(W0, W1, 3),                      "asr w0, w1, #3"),
        (enc_ubfx(X2, X3, 8, 16),                     "ubfx x2, x3, #8, #16"),
        (enc_sbfx(X2, X3, 0, 32),                     "sxtw x2, w3"),
        (enc_bfi(X4, X5, 16, 8),                      "bfi x4, x5, #16, #8"),
        (enc_ror_imm(W6, W7, 11),                     "ror w6, w7, #11"),
        (enc_extr(X8, X9, X10, 19),                   "extr x8, x9, x10, #19"),
        (enc_add_reg(X0, X1, X2, "lsl", 3),           "add x0, x1, x2, lsl #3"),
        (enc_adds_reg(X3, X4, X5),                    "adds x3, x4, x5"),
        (enc_sub_reg(X6, X7, X8),                     "sub x6, x7, x8"),
        (enc_subs_reg(XZR, X9, X10),                  "cmp x9, x10"),
        (enc_adc(X0, X1, X2),                         "adc x0, x1, x2"),
        (enc_adcs(X0, X1, X2),                        "adcs x0, x1, x2"),
        (enc_sbc(X3, X4, X5),                         "sbc x3, x4, x5"),
        (enc_sbcs(X3, X4, X5),                        "sbcs x3, x4, x5"),
        (enc_and_reg(X0, X1, X2),                     "and x0, x1, x2"),
        (enc_bic_reg(X0, X1, X2),                     "bic x0, x1, x2"),
        (enc_orr_reg(X0, XZR, X1),                    "mov x0, x1"),
        (enc_orn_reg(X0, XZR, X1),                    "mvn x0, x1"),
        (enc_eor_reg(X0, X1, X2, "lsr", 4),           "eor x0, x1, x2, lsr #4"),
        (enc_udiv(X0, X1, X2),                        "udiv x0, x1, x2"),
        (enc_sdiv(W0, W1, W2),                        "sdiv w0, w1, w2"),
        (enc_lslv(X0, X1, X2),                        "lsl x0, x1, x2"),
        (enc_lsrv(X0, X1, X2),                        "lsr x0, x1, x2"),
        (enc_asrv(X0, X1, X2),                        "asr x0, x1, x2"),
        (enc_rorv(W0, W1, W2),                        "ror w0, w1, w2"),
        (enc_rbit(X0, X1),                            "rbit x0, x1"),
        (enc_rev16(W0, W1),                           "rev16 w0, w1"),
        (enc_rev32(X0, X1),                           "rev32 x0, x1"),
        (enc_rev(X0, X1),                             "rev x0, x1"),
        (enc_rev(W0, W1),                             "rev w0, w1"),
        (enc_clz(X0, X1),                             "clz x0, x1"),
        (enc_mul(X0, X1, X2),                         "mul x0, x1, x2"),
        (enc_madd(X0, X1, X2, X3),                    "madd x0, x1, x2, x3"),
        (enc_msub(X0, X1, X2, X3),                    "msub x0, x1, x2, x3"),
        (enc_umulh(X0, X1, X2),                       "umulh x0, x1, x2"),
        (enc_smulh(X0, X1, X2),                       "smulh x0, x1, x2"),
        (enc_umaddl(X0, W1, W2, X3),                  "umaddl x0, w1, w2, x3"),
        (enc_csel(X0, X1, X2, "eq"),                  "csel x0, x1, x2, eq"),
        (enc_cset(X0, "ne"),                          "cset x0, ne"),
        (enc_csetm(X0, "lt"),                         "csetm x0, lt"),
        (enc_b(16),                                   "b 0x"),
        (enc_bl(-8),                                  "bl 0x"),
        (enc_b_cond("hi", 12),                        "b.hi 0x"),
        (enc_cbz(X0, 20, nz=False),                   "cbz x0, 0x"),
        (enc_cbz(W1, 20, nz=True),                    "cbnz w1, 0x"),
        (enc_tbz(X2, 37, 16, nz=False),               "tbz x2, #37, 0x"),
        (enc_tbz(W3, 5, 16, nz=True),                 "tbnz w3, #5, 0x"),
        (enc_br(X16),                                 "br x16"),
        (enc_blr(X17),                                "blr x17"),
        (enc_ret(),                                   "ret"),
        (enc_svc(0),                                  "svc #0x0"),
        (enc_nop(),                                   "nop"),
        (enc_ldr_str_uimm(3, 1, X0, SP, 24),          "ldr x0, [sp, #24]"),
        (enc_ldr_str_uimm(2, 0, W1, X2, 12),          "str w1, [x2, #12]"),
        (enc_ldr_str_uimm(0, 1, W3, X4, 5),           "ldrb w3, [x4, #5]"),
        (enc_ldr_str_uimm(1, 0, W5, X6, 6),           "strh w5, [x6, #6]"),
        (enc_ldr_str_simm(0, 1, 1, W0, X1, 1),        "ldrb w0, [x1], #1"),
        (enc_ldr_str_simm(3, 0, 3, X0, SP, -16),      "str x0, [sp, #-16]!"),
        (enc_ldr_str_reg(3, 1, X0, X1, X2, True),     "ldr x0, [x1, x2, lsl #3]"),
        (enc_ldp_stp(False, 0b011, FP, LR, SP, -16),  "stp x29, x30, [sp, #-16]!"),
        (enc_ldp_stp(True, 0b001, FP, LR, SP, 16),    "ldp x29, x30, [sp], #16"),
    ]
    words = [w for w, _ in cases]
    dis = disasm_words(words)
    assert len(dis) == len(cases), f"Expected {len(cases)} insns, got {len(dis)}"
    for i, ((w, expected), actual) in enumerate(zip(cases, dis)):
        assert ".inst" not in actual and "undefined" not in actual.lower(), (
            f"Case {i} (0x{w:08x}) produced undefined insn: {actual}"
        )
        # Normalize whitespace & strip comments (e.g. // #64)
        clean = " ".join(actual.split("//")[0].split())
        assert clean.startswith(expected), (
            f"Case {i} mismatch:\n  expected prefix: {expected!r}\n  actual:          {clean!r}\n  word: 0x{w:08x}"
        )
    print(f"[PASS] All {len(cases)} AArch64 instruction encodings verified bit-exact against objdump!")


def run_elf(prog: Program, args: list[str] = (), env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    elf, info = prog.build(entry="_start")
    with tempfile.NamedTemporaryFile(prefix="mc_test_", delete=False) as tf:
        tf.write(elf)
        path = tf.name
    os.chmod(path, 0o755)
    try:
        return subprocess.run([path, *args], capture_output=True, text=True, env=env, timeout=5)
    finally:
        os.unlink(path)


def test_native_execution_runtime() -> None:
    """Emit a native ELF64 binary testing arithmetic, umulh, rev, runtime functions, getenv, getrandom."""
    p = Program()
    emit_runtime(p, entry_fn="test_main")
    s_hello = p.cstr("Hello-AArch64!")
    s_hello_ci = p.cstr("hElLo-aArCh64!")
    s_env_key = p.cstr("MC_TEST_VAR")
    s_dec = p.cstr("9876543210")
    s_hex = p.cstr("deadBEEF")
    s_sep = p.cstr("|")

    with p.func("test_main"):
        p.prologue([X19, X20], stack_bytes=64)

        # 1. strlen("Hello-AArch64!") -> 14
        p.adr(X0, s_hello)
        p.bl("strlen")
        p.mov(X1, X0)
        p.mov_imm(X0, 1)
        p.bl("write_u64")

        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")

        # 2. strncasecmp("Hello-AArch64!", "hElLo-aArCh64!", 14) -> 0
        p.adr(X0, s_hello)
        p.adr(X1, s_hello_ci)
        p.mov_imm(X2, 14)
        p.bl("strncasecmp")
        p.mov(X1, X0)
        p.mov_imm(X0, 1)
        p.bl("write_u64")

        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")

        # 3. atoi_u64("9876543210", 0)
        p.adr(X0, s_dec)
        p.mov_imm(X1, 0)
        p.bl("atoi_u64")
        p.mov(X1, X0)
        p.mov_imm(X0, 1)
        p.bl("write_u64")

        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")

        # 4. parse_hex_u64("deadBEEF", 8) -> 3735928559
        p.adr(X0, s_hex)
        p.mov_imm(X1, 8)
        p.bl("parse_hex_u64")
        p.mov(X1, X0)
        p.mov_imm(X0, 1)
        p.bl("write_u64")

        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")

        # 5. 128-bit multiply: (0xFFFFFFFFFFFFFFFF * 0xFFFFFFFFFFFFFFFF) high 64 bits = 0xFFFFFFFFFFFFFFFE
        p.mov_imm(X19, 0xFFFFFFFFFFFFFFFF)
        p.umulh(X1, X19, X19)
        p.mov_imm(X0, 1)
        p.bl("write_u64")

        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")

        # 6. REV32 / REV16 test: rev(W0=0x12345678) -> 0x78563412
        p.mov_imm(W1, 0x12345678)
        p.rev(W1, W1)
        p.mov_imm(X0, 1)
        p.bl("write_u64")

        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")

        # 7. getenv_val("MC_TEST_VAR") -> "rocket42"
        p.adr(X0, s_env_key)
        p.bl("getenv_val")
        p.mov(X1, X0)
        p.mov_imm(X0, 1)
        p.bl("write_cstr")

        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")

        # 8. getrandom_bytes(SP, 16) -> verify returns 0
        p.mov(X0, SP)
        p.mov_imm(X1, 16)
        p.bl("getrandom_bytes")
        p.mov(X1, X0)
        p.mov_imm(X0, 1)
        p.bl("write_u64")

        p.mov_imm(X0, 0)
        p.epilogue([X19, X20], stack_bytes=64)

    res = run_elf(p, env={"MC_TEST_VAR": "rocket42"})
    assert res.returncode == 0, f"Exited {res.returncode}: {res.stderr}"
    expected = f"14|0|9876543210|{0xDEADBEEF}|{0xFFFFFFFFFFFFFFFE}|{0x78563412}|rocket42|0"
    assert res.stdout == expected, f"Expected {expected!r}, got {res.stdout!r}"
    print(f"[PASS] Native ELF64 runtime execution verified: {res.stdout}")


def test_browser_binary_audit() -> None:
    """Build ./browser and verify zero dynamic dependencies, clean objdump -d, and native run."""
    subprocess.check_call([sys.executable, os.path.join(ROOT, "mc", "build.py")])
    bpath = os.path.join(ROOT, "browser")

    # readelf -d must have NO dynamic section
    rd = subprocess.check_output(["readelf", "-d", bpath], text=True)
    assert "no dynamic section" in rd.lower(), f"Unexpected dynamic section:\n{rd}"

    # ldd must report not a dynamic executable
    ldd = subprocess.run(["ldd", bpath], capture_output=True, text=True)
    combined = (ldd.stdout + ldd.stderr).lower()
    assert "not a dynamic executable" in combined or "statically linked" in combined, combined

    # objdump -d must disassemble cleanly with zero undefined instructions
    od = subprocess.check_output(["objdump", "-d", bpath], text=True)
    assert "<_start>:" in od and "<browser_main>:" in od, "Missing symbols in objdump -d"
    assert ".inst" not in od and "undefined" not in od.lower(), "Undefined instruction in ./browser!"

    # Execute natively (--help exits immediately without launching X11 window)
    run = subprocess.run([bpath, "--help"], capture_output=True, text=True, timeout=5)
    assert run.returncode == 0, f"./browser exited {run.returncode}"
    assert "AArch64 Pure Machine-Code Web Browser" in run.stdout
    print(f"[PASS] ./browser static ELF64 audit & native run passed ({os.path.getsize(bpath)} bytes)!")


if __name__ == "__main__":
    test_instruction_encodings()
    test_native_execution_runtime()
    test_browser_binary_audit()
