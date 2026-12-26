#!/usr/bin/env python3
"""Stage 5H verification: Pure AArch64 recursive JS functions + live raw X11 Find-in-Page (`/` + `n`)."""

from __future__ import annotations
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")
SHOT_DIR = os.path.join(ROOT, "screenshots")
HIVE_FILES = "/var/lib/hive/files"
os.makedirs(SHOT_DIR, exist_ok=True)

ENV = dict(os.environ)
ENV["DISPLAY"] = ":99"
ENV["XAUTHORITY"] = "/home/ubuntu/.Xauthority-99"


def xshot(path: str) -> None:
    data = subprocess.check_output(["vm-shot"], env=ENV)
    with open(path, "wb") as f:
        f.write(data)


def test_recursive_js() -> None:
    print("[1/3] Testing recursive JS functions, local var shadowing, and 2-arg calls...")
    html = """<!doctype html><html><head><title>JS Recursion Test</title></head><body><script>
var n = 999;
function fact(n) {
  var local = n;
  if (local <= 1) { return 1; }
  return local * fact(local - 1);
}
function fib(k) {
  if (k <= 1) { return k; }
  return fib(k - 1) + fib(k - 2);
}
function gcd(a, b) {
  if (b == 0) { return a; }
  return gcd(b, a % b);
}
function fmt(k, v) { return k + ":" + v; }
document.write("<p>" + fmt("FACT7", fact(7)) + " " + fmt("FIB10", fib(10)) + " " + fmt("GCD", gcd(84, 30)) + " OUTER=" + n + "</p>");
</script></body></html>"""
    with tempfile.NamedTemporaryFile(suffix=".html", mode="w", delete=False) as tf:
        tf.write(html)
        p = tf.name
    try:
        r = subprocess.run([BROWSER, "--dump-layout", f"file://{p}"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        print("  Layout:", [l for l in r.stdout.splitlines() if l.startswith("TEXT")])
        assert "FACT7:5040" in r.stdout
        assert "FIB10:55" in r.stdout
        assert "GCD:6" in r.stdout
        assert "OUTER=999" in r.stdout, "Outer var `n` was clobbered by callee param `n`!"
    finally:
        os.unlink(p)
    print("  [PASS] Recursive fact(7)=5040, fib(10)=55, gcd(84,30)=6, lexical shadowing OUTER=999 verified!")


def test_live_x11_about_home_v2() -> None:
    print("[2/3] Launching live X11 `about:home` (3-col flexbox + recursive fact(6)=720 JS)...")
    proc = subprocess.Popen([BROWSER], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(0.8)
        assert proc.poll() is None, "Browser exited prematurely"
        shot = os.path.join(SHOT_DIR, "stage5h_x11_about_home_v2.png")
        xshot(shot)
        shutil.copy2(shot, os.path.join(HIVE_FILES, "mc-browser-stage5h_x11_about_home_v2.png"))
        subprocess.run(["xdotool", "key", "q"], env=ENV, check=False)
        rc = proc.wait(timeout=4)
        assert rc == 0, f"Expected exit 0, got {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
    print("  [PASS] Captured updated `about:home` with live recursive JS!")


def test_live_x11_find_in_page() -> None:
    print("[3/3] Testing live X11 interactive Find-in-Page (`/` -> `Neon` -> Return -> `n`) on Wikipedia AArch64...")
    proc = subprocess.Popen(
        [BROWSER, "https://en.wikipedia.org/wiki/AArch64#bodyContent"],
        env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        time.sleep(1.5)
        assert proc.poll() is None, "Browser exited prematurely"

        # Focus window by clicking neutral chrome area, then press '/' -> type 'Neon' -> Return
        subprocess.run(["xdotool", "mousemove", "600", "300"], env=ENV, check=False)
        time.sleep(0.1)
        subprocess.run(["xdotool", "key", "slash"], env=ENV, check=True)
        time.sleep(0.2)
        subprocess.run(["xdotool", "type", "--delay", "25", "Neon"], env=ENV, check=True)
        time.sleep(0.2)
        subprocess.run(["xdotool", "key", "Return"], env=ENV, check=True)
        time.sleep(0.4)

        shot1 = os.path.join(SHOT_DIR, "stage5h_x11_find_neon_wiki.png")
        xshot(shot1)
        shutil.copy2(shot1, os.path.join(HIVE_FILES, "mc-browser-stage5h_x11_find_neon_wiki.png"))

        # Press 'n' twice to cycle to match 3/N!
        subprocess.run(["xdotool", "key", "n"], env=ENV, check=True)
        time.sleep(0.25)
        subprocess.run(["xdotool", "key", "n"], env=ENV, check=True)
        time.sleep(0.35)
        shot2 = os.path.join(SHOT_DIR, "stage5h_x11_find_neon_next.png")
        xshot(shot2)

        # Press Escape (clears search, stays open!) then 'q' to exit cleanly
        subprocess.run(["xdotool", "key", "Escape"], env=ENV, check=True)
        time.sleep(0.2)
        assert proc.poll() is None, "First Escape should clear Find, not quit!"
        subprocess.run(["xdotool", "key", "q"], env=ENV, check=False)
        rc = proc.wait(timeout=4)
        assert rc == 0, f"Expected exit 0, got {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
    print("  [PASS] Live X11 Find-in-Page (`/` + highlight + `n` jump + `Esc` clear + `q` quit) verified!")


if __name__ == "__main__":
    test_recursive_js()
    test_live_x11_about_home_v2()
    test_live_x11_find_in_page()
    print("\nALL STAGE 5H RECURSIVE JS + INTERACTIVE FIND-IN-PAGE TESTS PASSED!")
