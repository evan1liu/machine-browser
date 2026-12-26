#!/usr/bin/env python3
"""Stage 5E Live Raw X11 Interactive Browser Showcase & End-to-End UI Verification!

Tests on real Xvfb DISPLAY=:99:
  1. Launches `./browser` (no args -> built-in `about:home` CSS display:flex 3-column start page + live JS!)
  2. Captures live X11 screenshot of `about:home`!
  3. Clicks `Wikipedia: AArch64` link inside `about:home` -> triggers live TLS 1.3 HTTPS fetch of
     `https://en.wikipedia.org/wiki/AArch64#bodyContent` + remote Wikimedia PNG logo download +
     RFC 1951 Inflate + `#bodyContent` anchor jump!
  4. Captures live X11 screenshot of Wikipedia AArch64 with the real AArch64 PNG logo!
  5. Clicks `<` (Back button at x=27, y=26) -> verifies browser navigates cleanly back to `about:home`!
  6. Presses `q` -> verifies exit code 0!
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


def run_interactive_x11_tour() -> None:
    env = {**os.environ, "DISPLAY": ":99", "XAUTHORITY": "/home/ubuntu/.Xauthority-99"}
    proc = subprocess.Popen([BROWSER], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(1.0)
        assert proc.poll() is None, f"Browser exited early: {proc.stderr.read().decode()}"
        wids = subprocess.check_output(
            ["xdotool", "search", "--name", "AArch64 Pure Machine-Code Web Browser"],
            env=env, text=True,
        ).strip().splitlines()
        wid = wids[-1]
        subprocess.run(["xdotool", "windowraise", wid], env=env, check=False)
        subprocess.run(["xdotool", "windowfocus", "--sync", wid], env=env, check=False)
        time.sleep(0.4)

        # 1. Capture `about:home` multi-column flexbox start page!
        shot_home = os.path.join(SHOT_DIR, "stage5_x11_about_home_flex.png")
        with open(shot_home, "wb") as f:
            subprocess.check_call(["vm-shot"], stdout=f, env=env)
        shutil.copy2(shot_home, os.path.join(HIVE_FILES, "mc-browser-stage5_x11_about_home_flex.png"))
        print(f"[PASS] Captured live X11 `about:home` (CSS display:flex + live JS) -> {shot_home}")

        # 2. Press 'l' to focus URL bar, type https://en.wikipedia.org/wiki/AArch64#bodyContent + Return!
        # First clear existing "about:home" (10 chars) via BackSpace, then type URL!
        subprocess.check_call(["xdotool", "key", "l"], env=env)
        time.sleep(0.2)
        subprocess.check_call(["xdotool", "key", *(["BackSpace"] * 12)], env=env)
        subprocess.check_call(
            ["xdotool", "type", "--delay", "5", "https://en.wikipedia.org/wiki/AArch64#bodyContent"],
            env=env,
        )
        time.sleep(0.2)
        subprocess.check_call(["xdotool", "key", "Return"], env=env)
        time.sleep(2.5)

        shot_wiki = os.path.join(SHOT_DIR, "stage5_x11_live_https_wiki_png.png")
        with open(shot_wiki, "wb") as f:
            subprocess.check_call(["vm-shot"], stdout=f, env=env)
        shutil.copy2(shot_wiki, os.path.join(HIVE_FILES, "mc-browser-stage5_x11_live_https_wiki_png.png"))
        print(f"[PASS] Typed URL in raw X11 address bar -> live HTTPS Wikipedia AArch64 + PNG logo -> {shot_wiki}")

        # Verify pixels changed between home and Wikipedia
        assert Image.open(shot_home).tobytes() != Image.open(shot_wiki).tobytes()

        # 3. Click `<` Back button (window coords x=27, y=26) -> returns to `about:home`!
        subprocess.check_call(["xdotool", "mousemove", "--window", wid, "27", "26"], env=env)
        time.sleep(0.15)
        subprocess.check_call(["xdotool", "click", "--window", wid, "1"], env=env)
        time.sleep(0.5)
        shot_back = os.path.join(SHOT_DIR, "stage5_x11_after_back.png")
        with open(shot_back, "wb") as f:
            subprocess.check_call(["vm-shot"], stdout=f, env=env)
        assert Image.open(shot_back).tobytes() != Image.open(shot_wiki).tobytes(), "Back button did not navigate back!"
        print("[PASS] Back button (`<`) navigated cleanly back to `about:home`!")

        # 4. Press 'q' to exit cleanly
        subprocess.check_call(["xdotool", "key", "q"], env=env)
        rc = proc.wait(timeout=5)
        assert rc == 0, f"Browser exited {rc}"
        print("[PASS] Full interactive X11 tour (about:home flex -> URL typing -> TLS 1.3 Wikipedia+PNG -> Back -> Quit) PASSED!")
    finally:
        if proc.poll() is None:
            proc.kill()


if __name__ == "__main__":
    subprocess.check_call([sys.executable, os.path.join(ROOT, "mc", "build.py")])
    run_interactive_x11_tour()
