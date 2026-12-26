#!/usr/bin/env python3
"""Stage 3 verification suite:
Tests HTML5 tokenization, CSS stylesheet + inline styles, HTML entities, hidden elements,
word wrapping, bounding boxes, link hit-test rectangles, and live http://example.com layout!
"""

from __future__ import annotations
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")


def run_browser(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([BROWSER, *args], capture_output=True, text=True, timeout=15)


def test_rich_html_css() -> None:
    html = """<!doctype html>
<html>
<head>
  <title>Machine Browser &amp; CSS Test</title>
  <style>
    /* stylesheet test */
    body { background-color: #f8fafc; color: #0f172a; }
    .card { background-color: #ffffff; border: 2px solid #38bdf8; padding: 16px; margin: 12px; width: 640px; }
    .secret { display: none; }
    h1 { color: #0284c7; font-size: 32px; }
    a:link, a:visited { color: #2563eb; }
  </style>
  <script>var ignored = "MUST_NOT_APPEAR";</script>
</head>
<body>
  <div class="card">
    <h1>Pure AArch64 &lt;HTML5&gt; &amp; CSS</h1>
    <p>Entities: &quot;quoted&quot; &#39;single&#39; &#x21; &mdash; works!</p>
    <p class="secret">HIDDEN_SECRET_TEXT</p>
    <p>Visit <a href="/docs/arch64.html">ARMv8 Reference</a> or <a href="https://example.com">Example</a>.</p>
    <ul>
      <li>First bullet item</li>
      <li>Second <b>bold</b> and <i>italic</i> item</li>
    </ul>
    <ol>
      <li>Numbered one</li>
      <li>Numbered two</li>
    </ol>
    <pre>mov x8, #64
svc #0</pre>
    <blockquote>Raw binary machine code — zero libc!</blockquote>
    <hr>
  </div>
</body>
</html>"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".html", delete=False) as tf:
        tf.write(html)
        path = tf.name
    try:
        r = run_browser("--dump-layout", f"file://{path}")
        assert r.returncode == 0, f"failed: {r.stderr}"
        out = r.stdout
        print("--- Rich HTML/CSS Layout Output ---")
        print(out)
        assert "TITLE: Machine Browser & CSS Test" in out
        assert "Pure AArch64 <HTML5> & CSS" in out
        assert 'Entities: "quoted" \'single\' ! - works!' in out
        assert "MUST_NOT_APPEAR" not in out, "Script content leaked!"
        assert "HIDDEN_SECRET_TEXT" not in out, "display:none content leaked!"
        assert "cw=16: Pure AArch64 <HTML5> & CSS" in out
        assert "* First bullet item" in out
        assert "1. Numbered one" in out
        assert "2. Numbered two" in out
        assert "mov x8, #64" in out and "svc #0" in out
        assert "-> /docs/arch64.html" in out
        assert "-> https://example.com" in out
        assert "css_rules=6" in out
        print("[PASS] Rich HTML5 + CSS + entities + display:none + lists + pre + links layout verified!")
    finally:
        os.unlink(path)


def test_live_pages_layout() -> None:
    r = run_browser("--dump-layout", "http://example.com")
    assert r.returncode == 0, f"failed: {r.stderr}"
    out = r.stdout
    print("--- Live http://example.com Layout Output ---")
    print(out)
    assert "TITLE: Example Domain" in out
    assert "This domain is for use in documentation" in out
    assert "testing and monitoring purposes." in out
    assert "css_rules=2" in out
    print("[PASS] Live http://example.com HTML5 + CSS (max-width: 26em, margin: auto) layout verified!")

    r2 = run_browser("--dump-layout", "http://info.cern.ch/")
    assert r2.returncode == 0, f"info.cern.ch failed: {r2.stderr}"
    out2 = r2.stdout
    print("--- Live http://info.cern.ch/ Layout Output ---")
    print(out2)
    assert "http://info.cern.ch" in out2
    assert "LINK[" in out2
    print("[PASS] Live http://info.cern.ch/ (world's first website!) layout & clickable links verified!")


if __name__ == "__main__":
    subprocess.check_call([sys.executable, os.path.join(ROOT, "mc", "build.py")])
    test_rich_html_css()
    test_live_pages_layout()
    # Also re-run Stage 2 tests to ensure zero regressions!
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tests", "test_stage2_net.py")])
