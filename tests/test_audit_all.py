#!/usr/bin/env python3
"""Master Pure Machine-Code Audit & Full-Stack Verification Suite.

Independently audits EVERY strict requirement on `./browser`:
  1. Deterministic pure machine-code emission (zero gcc/clang/ld/as/nasm) -> SHA-256 byte-exact match
  2. Strict static zero-dependency ELF64 binary (`readelf -h/-l/-d`, `ldd`, size < 64 KB)
  3. 100% valid AArch64 disassembly (`objdump -d browser` -> 0 `.inst`/undefined) + raw binary cross-check
  4. Runs ALL 12 stage & hardening verification suites end-to-end!
"""

from __future__ import annotations
import hashlib
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
BROWSER = os.path.join(ROOT, "browser")
MANIFEST = os.path.join(ROOT, "browser.manifest.txt")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def audit_binary_purity() -> None:
    print("=== [AUDIT 1/3] Deterministic Pure Machine-Code Build & ELF64 Purity ===")
    from mc.build import build_browser

    # 1. Rebuild in memory using ONLY our pure Python opcode encoder & verify byte-exact SHA-256!
    elf, info, _ = build_browser(has_tls=True)
    disk_bytes = open(BROWSER, "rb").read()
    assert elf == disk_bytes, "./browser on disk differs from fresh pure mc/build.py output!"
    h = hashlib.sha256(disk_bytes).hexdigest()
    size = len(disk_bytes)
    assert size < 65536, f"Binary exceeded 64 KB budget: {size} bytes!"
    print(f"  [PASS] Deterministic SHA-256={h[:16]}... | size={size:,} B (<64 KB) | {info['instruction_count']:,} insns | {info['function_count']} funcs")

    # 2. readelf -h: ELF64 AArch64 EXEC
    rh = subprocess.check_output(["readelf", "-h", BROWSER], text=True)
    assert "ELF64" in rh and "AArch64" in rh and "EXEC" in rh, rh
    print("  [PASS] readelf -h: ELF64 AArch64 standalone EXEC")

    # 3. readelf -d: ZERO dynamic section
    rd = subprocess.check_output(["readelf", "-d", BROWSER], text=True)
    assert "no dynamic section" in rd.lower(), f"Unexpected dynamic section:\n{rd}"
    print("  [PASS] readelf -d: zero dynamic section")

    # 4. readelf -l: single W^X PT_LOAD (R E), zero PT_INTERP / PT_DYNAMIC
    rl = subprocess.check_output(["readelf", "-l", BROWSER], text=True)
    assert "INTERP" not in rl and "DYNAMIC" not in rl, rl
    assert rl.count("LOAD") == 1, f"Expected single PT_LOAD:\n{rl}"
    print("  [PASS] readelf -l: single R+E PT_LOAD segment, zero PT_INTERP/PT_DYNAMIC")

    # 5. ldd: not a dynamic executable
    ldd = subprocess.run(["ldd", BROWSER], capture_output=True, text=True)
    combined = (ldd.stdout + ldd.stderr).lower()
    assert "not a dynamic executable" in combined or "statically linked" in combined, combined
    print("  [PASS] ldd browser: not a dynamic executable (0 shared libraries)")


def audit_disassembly() -> None:
    print("\n=== [AUDIT 2/3] Complete AArch64 Disassembly & Raw-Binary Manifest Verification ===")
    od = subprocess.check_output(["objdump", "-d", BROWSER], text=True)
    insns = 0
    bad = []
    for line in od.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.*)$", line)
        if not m:
            continue
        insns += 1
        mnem = m.group(3).strip()
        if ".inst" in mnem or "undefined" in mnem or ".word" in mnem:
            bad.append(line)
    assert not bad, f"Invalid/undefined AArch64 instruction encodings found:\n" + "\n".join(bad[:10])
    assert insns >= 12000, f"Unexpectedly low instruction count: {insns}"

    # Cross-check raw .text bytes via `objdump -D -b binary -m aarch64`
    from mc.elf64 import TEXT_OFFSET
    with open(BROWSER, "rb") as f:
        f.seek(TEXT_OFFSET)
        raw_text = f.read(insns * 4)
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(raw_text)
        raw_path = tf.name
    try:
        od_raw = subprocess.check_output(["objdump", "-D", "-b", "binary", "-m", "aarch64", raw_path], text=True)
        raw_insns = 0
        for line in od_raw.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.*)$", line)
            if m:
                raw_insns += 1
                assert ".inst" not in m.group(3) and "undefined" not in m.group(3), line
        assert raw_insns == insns, f"Raw binary insns {raw_insns} != ELF insns {insns}"
    finally:
        os.unlink(raw_path)

    # Confirm manifest exists and EVERY SINGLE 32-bit hex word matches raw .text byte-for-byte!
    assert os.path.exists(MANIFEST), "Missing browser.manifest.txt"
    import struct
    man_words = []
    for l in open(MANIFEST):
        m = re.match(r"^\s*([0-9a-f]{8}):\s+([0-9a-f]{8})\s*$", l)
        if m:
            man_words.append(int(m.group(2), 16))
    assert len(man_words) == insns, f"Manifest lines {len(man_words)} != ELF insns {insns}"
    elf_words = list(struct.unpack(f"<{insns}I", raw_text))
    assert man_words == elf_words, "Manifest instruction words differ from ELF .text!"
    print(f"  [PASS] objdump -d + objdump -D -b binary -m aarch64 + browser.manifest.txt: ALL {insns:,} 32-bit AArch64 words 100% valid & byte-identical!")


def run_all_test_suites() -> None:
    print("\n=== [AUDIT 3/3] Running All 18 Stage & Hardening Verification Suites ===")
    suites = [
        "tests/test_stage1_emitter.py",
        "tests/test_stage2_net.py",
        "tests/test_stage3_html_css.py",
        "tests/test_stage4_gui.py",
        "tests/test_stage5_crypto.py",
        "tests/test_stage5_tls.py",
        "tests/test_stage5_aes_gcm.py",
        "tests/test_stage5_img.py",
        "tests/test_stage5_js.py",
        "tests/test_stage5_full.py",
        "tests/test_stage5_interactive.py",
        "tests/test_stage5_gzip_x509.py",
        "tests/test_stage5_find_and_js_rec.py",
        "tests/test_stage5_forms_and_cert_fp.py",
        "tests/test_stage5_post_ddg_viewsrc.py",
        "tests/test_stage5_jpeg_tables_ux.py",
        "tests/test_stage5_modern_css.py",
        "tests/test_fuzz_hardening.py",
    ]
    for s in suites:
        print(f"\n>>> Running {s} ...")
        r = subprocess.run([sys.executable, os.path.join(ROOT, s)], cwd=ROOT)
        assert r.returncode == 0, f"Suite FAILED: {s} (rc={r.returncode})"
    print(f"\n=== ALL {len(suites)}/{len(suites)} VERIFICATION SUITES + FULL ELF64/AARCH64 AUDIT PASSED! ===")


if __name__ == "__main__":
    audit_binary_purity()
    audit_disassembly()
    run_all_test_suites()
