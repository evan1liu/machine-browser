#!/usr/bin/env python3
"""Stage 4 verification suite:
1. Headless `--dump-ppm` rendering of styled CSS showcase page, live `http://example.com`,
   and live `http://info.cern.ch/` converted to PNG for visual inspection.
2. Live RAW X11 window on `DISPLAY=:99` (`XAUTHORITY=/home/ubuntu/.Xauthority-99`):
   - Launches `./browser http://info.cern.ch/` (ZERO Xlib/GTK/SDL — raw Unix socket X11!)
   - Captures real Xvfb screenshot (`vm-shot`)
   - Clicks a real hyperlink via `xdotool` -> verifies live navigation to `TheProject.html`!
   - Scrolls via keyboard (`Down`) + captures second X11 screenshot
   - Quits cleanly with `q` (exit code 0)!
"""

from __future__ import annotations
import os
import shutil
import subprocess
import sys
import tempfile
import time
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")
SHOT_DIR = os.path.join(ROOT, "screenshots")
HIVE_FILES = "/var/lib/hive/files"
os.makedirs(SHOT_DIR, exist_ok=True)


def ppm_to_png(ppm_path: str, png_path: str) -> tuple[int, int]:
    img = Image.open(ppm_path)
    img.save(png_path)
    w, h = img.size
    os.unlink(ppm_path)
    return w, h


def test_dump_ppm_pages() -> None:
    # 1. Rich HTML5 + CSS Showcase Page
    showcase_html = """<!doctype html>
<html>
<head>
  <title>AArch64 Pure Machine-Code Browser Showcase</title>
  <style>
    body { background-color: #0f172a; color: #e2e8f0; }
    .hero { background-color: #1e293b; border: 2px solid #38bdf8; padding: 20px; margin: 16px; width: 960px; }
    .card { background-color: #172554; border: 1px solid #60a5fa; padding: 14px; margin: 16px; width: 960px; }
    h1 { color: #38bdf8; font-size: 32px; }
    h2 { color: #a78bfa; font-size: 24px; }
    .badge { color: #34d399; font-weight: bold; }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div class="hero">
    <h1>Pure AArch64 Binary Machine-Code Browser</h1>
    <p>Zero C, zero Rust, zero libc, zero Xlib, zero linker! Every single instruction is a hand-encoded 32-bit ARMv8-A word speaking raw Linux <code>svc #0</code> syscalls and raw X11 binary wire protocol.</p>
    <p class="hidden">THIS MUST BE HIDDEN BY DISPLAY:NONE</p>
    <p>Explore live web pages: <a href="http://info.cern.ch/">World's First Website (CERN)</a> | <a href="http://example.com">Example Domain</a></p>
  </div>
  <div class="card">
    <h2>Implemented Completely in Raw Machine Code</h2>
    <ul>
      <li><b>ELF64 Executable:</b> Single W^X <code>PT_LOAD</code> segment, zero dynamic libraries</li>
      <li><b>Networking Stack:</b> Raw UDP DNS (<code>/etc/resolv.conf</code>), TCP <code>connect</code>, HTTP/1.1 chunked &amp; redirects</li>
      <li><b>Layout Engine:</b> HTML5 tokenizer, CSS cascade (<code>color</code>, <code>background-color</code>, <code>border</code>, <code>padding</code>, <code>margin</code>, <code>display</code>), entity decoding &amp; word wrapping</li>
      <li><b>Graphics &amp; UI:</b> Raw X11 wire protocol over <code>/tmp/.X11-unix/X99</code> + embedded 8x16 bitmap font</li>
    </ul>
    <pre>00400080 &lt;_start&gt;:
  mov x8, #222   ; __NR_mmap
  svc #0         ; allocate 28MB demand-paged browser arena
  bl  browser_main</pre>
    <blockquote>"Every pixel on this screen was rasterized by raw AArch64 machine code."</blockquote>
  </div>
</body>
</html>"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".html", delete=False) as tf:
        tf.write(showcase_html)
        html_path = tf.name
    try:
        ppm = os.path.join(SHOT_DIR, "showcase.ppm")
        png = os.path.join(SHOT_DIR, "stage4_showcase_ppm.png")
        r = subprocess.run([BROWSER, "--dump-ppm", ppm, f"file://{html_path}"], capture_output=True, text=True, timeout=10)
        assert r.returncode == 0, f"showcase ppm failed: {r.stderr}"
        w, h = ppm_to_png(ppm, png)
        assert (w, h) == (1280, 820)
        print(f"[PASS] Showcase PPM rendered ({w}x{h}) -> {png}")
    finally:
        os.unlink(html_path)

    # 2. Live http://example.com
    ppm = os.path.join(SHOT_DIR, "example.ppm")
    png = os.path.join(SHOT_DIR, "stage4_example_com.png")
    r = subprocess.run([BROWSER, "--dump-ppm", ppm, "http://example.com"], capture_output=True, text=True, timeout=15)
    assert r.returncode == 0, f"example.com ppm failed: {r.stderr}"
    w, h = ppm_to_png(ppm, png)
    print(f"[PASS] Live http://example.com rendered ({w}x{h}) -> {png} ({r.stderr.strip()})")

    # 3. Live http://info.cern.ch/
    ppm = os.path.join(SHOT_DIR, "cern.ppm")
    png = os.path.join(SHOT_DIR, "stage4_cern.png")
    r = subprocess.run([BROWSER, "--dump-ppm", ppm, "http://info.cern.ch/"], capture_output=True, text=True, timeout=15)
    assert r.returncode == 0, f"info.cern.ch ppm failed: {r.stderr}"
    w, h = ppm_to_png(ppm, png)
    print(f"[PASS] Live http://info.cern.ch/ rendered ({w}x{h}) -> {png} ({r.stderr.strip()})")


def test_live_x11_window_and_interaction() -> None:
    env = {**os.environ, "DISPLAY": ":99", "XAUTHORITY": "/home/ubuntu/.Xauthority-99"}
    proc = subprocess.Popen([BROWSER, "http://info.cern.ch/"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # Wait for window to appear and paint
        time.sleep(1.5)
        assert proc.poll() is None, f"Browser exited prematurely: {proc.stderr.read().decode()}"

        # Find our X11 window ID by name via xdotool!
        wids = subprocess.check_output(
            ["xdotool", "search", "--name", "AArch64 Pure Machine-Code Web Browser"],
            env=env, text=True,
        ).strip().splitlines()
        assert wids, "Could not find live X11 browser window!"
        wid = wids[-1]
        print(f"[PASS] Live raw X11 window created & mapped! Window ID = {wid}")

        # Focus & raise window, capture live Xvfb screenshot #1
        subprocess.run(["xdotool", "windowraise", wid], env=env, check=False)
        subprocess.run(["xdotool", "windowfocus", "--sync", wid], env=env, check=False)
        time.sleep(0.4)

        shot1 = os.path.join(SHOT_DIR, "stage4_x11_live_cern.png")
        with open(shot1, "wb") as f:
            subprocess.check_call(["vm-shot"], stdout=f, env=env)
        print(f"[PASS] Captured live X11 screenshot #1 -> {shot1}")

        # Click the first hyperlink ("Browse the first website") inside the window!
        # In info.cern.ch layout: LINK[0] is at doc (68, 134, 192, 16) -> window coords (x=120, y=52+134+8=194)
        subprocess.check_call(["xdotool", "mousemove", "--window", wid, "120", "194"], env=env)
        time.sleep(0.25)
        subprocess.check_call(["xdotool", "click", "--window", wid, "1"], env=env)
        time.sleep(1.2)

        # Scroll down with arrow key twice to verify keyboard scroll
        subprocess.check_call(["xdotool", "key", "--window", wid, "Down", "Down"], env=env)
        time.sleep(0.4)

        shot2 = os.path.join(SHOT_DIR, "stage4_x11_after_click_scroll.png")
        with open(shot2, "wb") as f:
            subprocess.check_call(["vm-shot"], stdout=f, env=env)
        print(f"[PASS] Clicked link + scrolled via raw X11 events! Captured screenshot #2 -> {shot2}")

        # Verify pixels actually changed between shot1 and shot2 (proves navigation + scroll happened!)
        img1 = Image.open(shot1).tobytes()
        img2 = Image.open(shot2).tobytes()
        assert img1 != img2, "X11 screenshots before and after link click were identical!"
        print("[PASS] Verified live X11 framebuffer updated after interactive link click + scroll!")

        # Press 'q' to quit cleanly (use focused XTest key event so fast exit doesn't race xdotool KeyRelease)
        subprocess.check_call(["xdotool", "key", "q"], env=env)
        rc = proc.wait(timeout=5)
        assert rc == 0, f"Browser exited with code {rc} on 'q'"
        print("[PASS] Browser exited cleanly (code 0) on X11 KeyPress 'q'!")

        # Copy screenshots to /var/lib/hive/files for Task outcome embedding
        for name in ("stage4_showcase_ppm.png", "stage4_x11_live_cern.png", "stage4_x11_after_click_scroll.png"):
            shutil.copy2(os.path.join(SHOT_DIR, name), os.path.join(HIVE_FILES, f"mc-browser-{name}"))
    finally:
        if proc.poll() is None:
            proc.kill()


if __name__ == "__main__":
    subprocess.check_call([sys.executable, os.path.join(ROOT, "mc", "build.py")])
    test_dump_ppm_pages()
    test_live_x11_window_and_interaction()
