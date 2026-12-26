#!/usr/bin/env python3
"""Stage 5B Live HTTPS / TLS 1.3 End-to-End Verification Suite!

Tests our ZERO-OpenSSL, ZERO-libc pure AArch64 machine-code TLS 1.3 client directly against:
  1. https://example.com
  2. https://news.ycombinator.com
  3. https://en.wikipedia.org/wiki/AArch64
Captures visual screenshots of ALL live HTTPS pages in both headless PPM and live X11 window!
"""

from __future__ import annotations
import os
import shutil
import subprocess
import sys
import time
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")
SHOT_DIR = os.path.join(ROOT, "screenshots")
HIVE_FILES = "/var/lib/hive/files"
os.makedirs(SHOT_DIR, exist_ok=True)


def ppm_to_png(ppm_path: str, png_path: str) -> None:
    img = Image.open(ppm_path)
    img.save(png_path)
    os.unlink(ppm_path)


def test_live_https_sites() -> None:
    sites = [
        ("https://example.com", "Example Domain", "stage5_https_example.png"),
        ("https://news.ycombinator.com", "Hacker News", "stage5_https_hn.png"),
        ("https://en.wikipedia.org/wiki/AArch64", "AArch64", "stage5_https_wiki_aarch64.png"),
    ]
    for url, expect_text, png_name in sites:
        ppm = os.path.join(SHOT_DIR, png_name.replace(".png", ".ppm"))
        png = os.path.join(SHOT_DIR, png_name)
        r = subprocess.run([BROWSER, "--dump-ppm", ppm, url], capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, f"HTTPS fetch/render failed for {url}:\nstderr={r.stderr}\nstdout={r.stdout}"
        assert "STATUS: 200" in r.stderr, f"Expected HTTP 200 for {url}, got: {r.stderr}"
        ppm_to_png(ppm, png)
        shutil.copy2(png, os.path.join(HIVE_FILES, f"mc-browser-{png_name}"))

        # Also check layout text contains expected title/text
        r2 = subprocess.run([BROWSER, "--dump-layout", url], capture_output=True, text=True, timeout=20)
        assert r2.returncode == 0 and expect_text in r2.stdout, (
            f"Expected {expect_text!r} in layout of {url}, got:\n{r2.stdout[:400]}"
        )
        print(f"[PASS] LIVE HTTPS TLS 1.3 rendered {url} -> {png} ({r.stderr.strip()})")


def test_live_x11_https_hn() -> None:
    """Open live https://news.ycombinator.com in the REAL raw X11 browser window & capture screenshot!"""
    env = {**os.environ, "DISPLAY": ":99", "XAUTHORITY": "/home/ubuntu/.Xauthority-99"}
    proc = subprocess.Popen([BROWSER, "https://news.ycombinator.com"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(2.0)
        assert proc.poll() is None, f"Browser exited early: {proc.stderr.read().decode()}"
        wids = subprocess.check_output(
            ["xdotool", "search", "--name", "AArch64 Pure Machine-Code Web Browser"],
            env=env, text=True,
        ).strip().splitlines()
        wid = wids[-1]
        subprocess.run(["xdotool", "windowraise", wid], env=env, check=False)
        subprocess.run(["xdotool", "windowfocus", "--sync", wid], env=env, check=False)
        time.sleep(0.4)

        shot = os.path.join(SHOT_DIR, "stage5_x11_live_https_hn.png")
        with open(shot, "wb") as f:
            subprocess.check_call(["vm-shot"], stdout=f, env=env)
        shutil.copy2(shot, os.path.join(HIVE_FILES, "mc-browser-stage5_x11_live_https_hn.png"))
        print(f"[PASS] Captured live raw X11 HTTPS screenshot of Hacker News -> {shot}")

        subprocess.check_call(["xdotool", "key", "q"], env=env)
        rc = proc.wait(timeout=5)
        assert rc == 0, f"Browser exited {rc}"
        print("[PASS] Live X11 HTTPS Hacker News exited cleanly!")
    finally:
        if proc.poll() is None:
            proc.kill()


if __name__ == "__main__":
    subprocess.check_call([sys.executable, os.path.join(ROOT, "mc", "build.py")])
    test_live_https_sites()
    test_live_x11_https_hn()
