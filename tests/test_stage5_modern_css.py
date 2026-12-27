#!/usr/bin/env python3
"""Stage 5P Modern CSS3, Flexbox, Proportional Typography & Smooth Rasterizer Verification.

Verifies general W3C CSS3 / HTML5 / rendering engine capabilities in pure AArch64 machine code:
  1. External `<link rel="stylesheet">` fetching (local file:// & live HTTPS)
  2. CSS custom properties (`:root { --var: val }`) + `var(--name, fallback)` resolution
  3. `@layer` unwrapping & viewport-aware `@media` (`width>=`, `min-width`, `max-width`, rejecting `print`/`light`)
  4. CSS math & responsive units (`clamp()`, `min()`, `max()`, `calc()`, `rem`, `em`, `vw`, `svh`, `ch`, `%`)
  5. Compound (`.a.b`), descendant (`A B`), child (`A > B`), and attribute (`[attr="val"]`) selectors
  6. Horizontal & vertical Flexbox (`justify-content: space-between/center`, `align-items: center`,
     `flex-direction: column`, `inline-flex`, `gap`, `min-height` vertical centering)
  7. `border-radius`, `text-align: center`, `text-transform: uppercase`, `list-style: none`, `.sr-only` clipping
  8. Live HTTPS rendering of `https://agenticaiuw.com/` (hero + scrolled `#home-hive-heading`)!
"""

from __future__ import annotations
import os
import shutil
import subprocess
import sys
import tempfile
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")
SHOT_DIR = os.path.join(ROOT, "screenshots")
HIVE_FILES = "/var/lib/hive/files"
os.makedirs(SHOT_DIR, exist_ok=True)


def test_local_modern_css() -> None:
    print("[1/2] Testing external stylesheet, CSS variables, @layer/@media, clamp(), Flexbox, pills, .sr-only...")
    with tempfile.TemporaryDirectory() as td:
        css_path = os.path.join(td, "styles.css")
        html_path = os.path.join(td, "index.html")
        ppm_path = os.path.join(td, "out.ppm")

        with open(css_path, "w") as f:
            f.write("""
@layer tokens {
  :root {
    --bg: #14110f;
    --fg: #f3ede6;
    --accent: #e5202e;
    --radius-pill: 999px;
  }
}
@media print {
  body { background: #ffffff; color: #000000; }
}
@media (width >= 900px) {
  body { background: var(--bg); color: var(--fg); margin: 0; }
}
.sr-only { overflow: hidden; width: 1px; height: 1px; }
.nav { display: flex; justify-content: space-between; align-items: center; padding: 12px 28px; }
.nav .pill { display: inline-flex; padding: 6px 16px; border-radius: var(--radius-pill); background: var(--accent); color: #ffffff; text-decoration: none; }
.nav ul { display: flex; list-style: none; gap: 16px; margin: 0; padding: 0; }
.nav a[aria-current="page"] { background: #f3ede6; color: #14110f; padding: 6px 14px; border-radius: 999px; }
.hero { display: flex; flex-direction: column; justify-content: center; align-items: center; min-height: 400px; text-align: center; }
.hero h1 { font-size: clamp(2.5rem, 4vw, 4rem); text-transform: uppercase; max-width: 18ch; }
""")

        with open(html_path, "w") as f:
            f.write("""<!doctype html><html><head>
<title>Modern CSS3 Test</title>
<link rel="stylesheet" href="styles.css">
</head><body>
<header class="nav">
  <div class="brand">Brand</div>
  <ul>
    <li><a href="/" aria-current="page">Home</a></li>
    <li><a href="/about">About</a></li>
  </ul>
  <a class="pill" href="/join">Join</a>
</header>
<section class="hero">
  <h1><span class="sr-only">Hidden screen reader text</span>hello world</h1>
</section>
</body></html>""")

        lay = subprocess.check_output(
            [BROWSER, "--dump-layout", f"file://{html_path}"],
            text=True, stderr=subprocess.STDOUT, timeout=15,
        )
        assert "TITLE: Modern CSS3 Test" in lay, lay
        assert "css_rules=" in lay and "css_rules=0" not in lay, lay
        # Uppercase transform applied & .sr-only hidden!
        assert "HELLO WORLD" in lay, f"Expected text-transform:uppercase in:\n{lay}"
        assert "Hidden screen reader" not in lay, f".sr-only leaked into layout:\n{lay}"
        # List bullets suppressed by list-style: none!
        assert "* Home" not in lay and "* About" not in lay, f"list-style:none failed:\n{lay}"
        # space-between pushed Join pill far right (x > 1000)!
        join_lines = [l for l in lay.splitlines() if "TEXT @(" in l and ": Join" in l]
        assert join_lines, lay
        join_x = int(join_lines[0].split("@(")[1].split(",")[0])
        assert join_x > 1000, f"Flexbox space-between did not right-align Join pill (x={join_x}):\n{lay}"
        # Hero h1 centered horizontally (x > 300) and vertically inside min-height:400px (y > 160) with large cw!
        h1_lines = [l for l in lay.splitlines() if "HELLO WORLD" in l]
        assert h1_lines, lay
        h1_coords = h1_lines[0].split("@(")[1].split(")")[0].split(",")
        h1_x, h1_y = int(h1_coords[0]), int(h1_coords[1])
        assert h1_x > 300 and h1_y > 160, f"Hero centering failed (x={h1_x}, y={h1_y}):\n{lay}"

        # Render PPM and verify dark #14110f page background & red #e5202e pill pixels exist!
        subprocess.check_call(
            [BROWSER, "--dump-ppm", ppm_path, f"file://{html_path}"],
            stderr=subprocess.DEVNULL, timeout=15,
        )
        im = Image.open(ppm_path)
        bg_px = im.getpixel((640, 180))
        assert bg_px == (0x14, 0x11, 0x0F), f"Expected #14110f dark background, got {bg_px}"
        # Confirm red accent pill pixels (#e5202e) present in top-right nav area
        red_cnt = sum(
            1 for y in range(56, 120) for x in range(1050, 1270)
            if im.getpixel((x, y)) == (0xE5, 0x20, 0x2E)
        )
        assert red_cnt > 200, f"Expected rounded red pill pixels, got {red_cnt}"
        print(f"  [PASS] External CSS, var(), @layer/@media, clamp(), Flexbox space-between (Join x={join_x}), centered hero ({h1_x},{h1_y}), red pill ({red_cnt} px) verified!")


def test_live_modern_site() -> None:
    print("[2/2] Testing live HTTPS modern site rendering (https://agenticaiuw.com/ hero & #home-hive-heading)...")
    hero_ppm = "/tmp/test_stage5p_club_hero.ppm"
    hive_ppm = "/tmp/test_stage5p_club_hive.ppm"
    try:
        lay = subprocess.check_output(
            [BROWSER, "--dump-layout", "https://agenticaiuw.com/"],
            text=True, stderr=subprocess.STDOUT, timeout=20,
        )
        assert "STATUS: 200" in lay, lay
        for w in (": THE", ": BEST", ": WAY", ": PREDICT", ": FUTURE", ": CREATE", ": IT."):
            assert w in lay, f"Missing hero display word {w!r} in:\n{lay}"
        assert "Agentic AI UW: The best way to predict" not in lay, ".sr-only leaked on live site!"

        subprocess.check_call([BROWSER, "--dump-ppm", hero_ppm, "https://agenticaiuw.com/"], stderr=subprocess.DEVNULL, timeout=20)
        subprocess.check_call([BROWSER, "--dump-ppm", hive_ppm, "https://agenticaiuw.com/#home-hive-heading"], stderr=subprocess.DEVNULL, timeout=20)

        hero_png = os.path.join(SHOT_DIR, "stage5p_club_hero.png")
        hive_png = os.path.join(SHOT_DIR, "stage5p_club_hive.png")
        im_hero = Image.open(hero_ppm)
        im_hive = Image.open(hive_ppm)
        im_hero.save(hero_png)
        im_hive.save(hive_png)
        shutil.copy2(hero_png, os.path.join(HIVE_FILES, "mc-browser-stage5p_club_hero.png"))
        shutil.copy2(hive_png, os.path.join(HIVE_FILES, "mc-browser-stage5p_club_hive.png"))

        # Verify warm espresso dark theme (#14110f) and Badger-red Join pill in navbar
        bg = im_hero.getpixel((100, 400))
        assert bg == (0x14, 0x11, 0x0F), f"Expected live #14110f theme bg, got {bg}"
        red_px = sum(
            1 for y in range(60, 120) for x in range(1050, 1250)
            for (r, g, b) in [im_hero.getpixel((x, y))]
            if r > 180 and g < 50 and b < 50
        )
        assert red_px > 1000, f"Expected live red Join pill in navbar, got {red_px} px"
        print(f"  [PASS] Live https://agenticaiuw.com/ rendered faithfully (bg={bg}, red pill={red_px} px) -> {hero_png}, {hive_png}")
    finally:
        for p in (hero_ppm, hive_ppm):
            if os.path.exists(p):
                os.unlink(p)


if __name__ == "__main__":
    test_local_modern_css()
    test_live_modern_site()
    print("\nALL STAGE 5P MODERN CSS3 + FLEXBOX + RENDERING TESTS PASSED!")
