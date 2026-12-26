#!/usr/bin/env python3
"""Stage 5D Pure AArch64 Machine-Code JavaScript Evaluator Verification!"""

from __future__ import annotations
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mc.arch64 import *
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_html import emit_html_css
from mc.mod_js import emit_js
from mc.state import ST_PTR_TITLE, ST_TITLE_LEN, ST_PAGE_BG


def test_js_engine() -> None:
    script = b"""
    // Pure AArch64 Machine-Code JS Fibonacci & DOM test!
    document.title = "JS Dynamic Title 2026";
    document.body.style.backgroundColor = "#112233";
    var a = 0;
    var b = 1;
    document.write("<ul>");
    for (var i = 1; i <= 7; i++) {
        var next = a + b;
        if (i % 2 == 1) {
            document.write("<li>F(" + i + ")=" + b + "</li>");
        } else {
            document.write("<li><b>F(" + i + ")=" + b + "</b></li>");
        }
        a = b;
        b = next;
    }
    document.write("</ul>");
    """
    p = Program()
    emit_runtime(p, entry_fn="js_test_main")
    # Need parse_css_color from mod_html (or minimal stub)
    emit_html_css(p)
    emit_js(p)

    lbl_sc = p.rodata(script, align=8)
    s_sep  = p.cstr("\n---\n")

    with p.func("js_test_main"):
        p.prologue([X19, X20])
        p.adr(X0, lbl_sc); p.mov_imm(X1, len(script)); p.bl("js_eval_script")
        p.mov(X19, X0); p.mov(X20, X1)

        # Print title, bg hex, and document.write HTML
        p.mov_imm(X0, 1); p.ldr(X1, STATE, ST_PTR_TITLE); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.ldr(X1, STATE, ST_PAGE_BG); p.bl("write_u64")
        p.mov_imm(X0, 1); p.adr(X1, s_sep); p.bl("write_cstr")
        p.mov_imm(X0, 1); p.mov(X1, X19); p.mov(X2, X20); p.bl("write_all")
        p.mov_imm(X0, 0)
        p.epilogue([X19, X20])

    elf, info = p.build(entry="_start")
    with tempfile.NamedTemporaryFile(prefix="mc_js_", delete=False) as tf:
        tf.write(elf)
        path = tf.name
    os.chmod(path, 0o755)
    try:
        r = subprocess.run([path], capture_output=True, text=True, timeout=5)
        assert r.returncode == 0, f"JS binary exited {r.returncode}: {r.stderr}"
        parts = r.stdout.split("\n---\n")
        assert parts[0] == "JS Dynamic Title 2026", f"title mismatch: {parts[0]!r}"
        assert int(parts[1]) == 0x112233, f"bg mismatch: {parts[1]}"
        expected_html = (
            "<ul><li>F(1)=1</li><li><b>F(2)=1</b></li><li>F(3)=2</li>"
            "<li><b>F(4)=3</b></li><li>F(5)=5</li><li><b>F(6)=8</b></li>"
            "<li>F(7)=13</li></ul>"
        )
        assert parts[2] == expected_html, f"HTML mismatch:\n  got: {parts[2]!r}\n  exp: {expected_html!r}"
        print(f"[PASS] Pure AArch64 Machine-Code JS Engine executed Fibonacci loop + DOM bindings EXACTLY!")
        print(f"       Title={parts[0]!r}, BG=0x{int(parts[1]):06x}, Output={parts[2]}")
    finally:
        os.unlink(path)


if __name__ == "__main__":
    test_js_engine()
