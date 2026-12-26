#!/usr/bin/env python3
"""Adversarial Fuzz & Live-Web Hardening Test Suite for Pure AArch64 `./browser`.

Verifies zero crashes (no SIGSEGV/SIGILL/SIGBUS/hang) across:
  1. Malformed, truncated, deeply nested HTML5 & pathological entities
  2. Malformed & modern CSS (`var()`, multi-value margins, @media, 500 rules)
  3. Adversarial JavaScript (infinite loops, infinite recursion, div-by-zero, garbage syntax)
  4. Corrupt/truncated/malicious PNG & BMP images (huge claimed dimensions, bad deflate)
  5. Corrupt HTTP `Content-Encoding: gzip` server fallback
  6. 10 real live HTTPS websites over pure AArch64 TLS 1.3 + GZIP
"""

from __future__ import annotations
import base64
import http.server
import os
import socketserver
import struct
import subprocess
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")


def run_html_case(name: str, html: bytes, expect_text: str | None = None) -> None:
    with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as tf:
        tf.write(html)
        p = tf.name
    ppm = p + ".ppm"
    try:
        r = subprocess.run(
            [BROWSER, "--dump-ppm", ppm, f"file://{p}"],
            capture_output=True, timeout=6,
        )
        assert r.returncode == 0, f"[{name}] crashed rc={r.returncode} stderr={r.stderr!r}"
        assert os.path.exists(ppm) and os.path.getsize(ppm) > 1000, f"[{name}] missing PPM"
        if expect_text:
            r2 = subprocess.run([BROWSER, "--dump-layout", f"file://{p}"], capture_output=True, timeout=6)
            assert r2.returncode == 0
            assert expect_text.encode() in r2.stdout, f"[{name}] missing {expect_text!r} in layout"
    finally:
        for f in (p, ppm):
            if os.path.exists(f):
                os.unlink(f)
    print(f"  [PASS] {name}")


def test_malformed_html_and_css() -> None:
    print("[1/5] Fuzzing malformed HTML5, deep nesting, pathological entities & CSS...")
    run_html_case("empty_doc", b"")
    run_html_case("truncated_tags", b"<<<div class='x' style='color:red' <p>hello <!-- unclosed comment")
    run_html_case("deep_nesting_200", b"<div>" * 200 + b"<p>DEEP_OK</p>" + b"</div>" * 200, "DEEP_OK")
    run_html_case("huge_attribute_20kb", b"<a href='" + b"A" * 20000 + b"'>HUGE_ATTR_OK</a>", "HUGE_ATTR_OK")
    run_html_case("bad_entities", b"<p>&; &amp &nonexistent; &#999999999; &#xZZZZ; &#0; ENT_OK</p>", "ENT_OK")
    run_html_case(
        "modern_css_torture",
        b"<style>/* unclosed comment? */ "
        b"@media (max-width:30em){ .a{width:50%} } "
        b"h2{margin:1.1em 0 .8em; padding:0.25em 0.35em; border:1px solid var(--c,#c8ccd1);} "
        + b".r" + b"x" * 200 + b"{color:#123456;background:linear-gradient(#eef,white);}\n" * 60
        + b"</style><p>CSS_OK</p>",
        "CSS_OK",
    )
    run_html_case(
        "svg_title_does_not_clobber",
        b"<html><head><title>REAL_TITLE</title></head><body><svg><title>SVG_ICON</title></svg><p>BODY_OK</p></body></html>",
        "TITLE: REAL_TITLE",
    )


def test_adversarial_js() -> None:
    print("[2/5] Fuzzing adversarial JavaScript (infinite loops, infinite recursion, div/0, garbage)...")
    run_html_case("js_infinite_while", b"<script>while(1){var x=1;}</script><p>AFTER_WHILE</p>", "AFTER_WHILE")
    run_html_case("js_infinite_for", b"<script>for(var i=0;i>=0;i++){}</script><p>AFTER_FOR</p>", "AFTER_FOR")
    run_html_case(
        "js_infinite_recursion_0arg",
        b"<script>function f(){return f();} f(); document.write('<p>REC0_OK</p>');</script>",
        "REC0_OK",
    )
    run_html_case(
        "js_infinite_recursion_1arg",
        b"<script>function g(n){return g(n+1);} g(1); document.write('<p>REC1_OK</p>');</script>",
        "REC1_OK",
    )
    run_html_case(
        "js_div_by_zero_and_garbage",
        b"<script>var a=10/0; var b=10%0; {{{((([[;; document.write('<p>DIV0_OK</p>');</script><p>SAFE</p>",
        "SAFE",
    )


def test_corrupt_images() -> None:
    print("[3/5] Fuzzing corrupt/truncated/malicious PNG & BMP images...")
    # 1. PNG claiming 65535x65535 dimensions (must reject cleanly without OOB!)
    bad_ihdr = b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sIIBBBBB4s", 13, b"IHDR", 65535, 65535, 8, 6, 0, 0, 0, b"\x00\x00\x00\x00")
    # 2. Truncated PNG with bogus zlib/deflate bytes
    bad_idat = b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sIIBBBBB4s", 13, b"IHDR", 10, 10, 8, 2, 0, 0, 0, b"\x00\x00\x00\x00")
    bad_idat += struct.pack(">I4s", 16, b"IDAT") + b"\x78\x9c\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\x00\x00" + b"\x00\x00\x00\x00"
    # 3. Corrupt BMP claiming 50000x50000
    bad_bmp = b"BM" + struct.pack("<IHHI", 54, 0, 0, 54) + struct.pack("<IiiHHIIIIII", 40, 50000, 50000, 1, 24, 0, 0, 0, 0, 0, 0)
    # 4. Random non-image bytes
    rand_b = b"\xde\xad\xbe\xef" * 64

    imgs = "".join(
        f'<img src="data:image/png;base64,{base64.b64encode(b).decode()}">'
        for b in (bad_ihdr, bad_idat, bad_bmp, rand_b)
    )
    run_html_case("corrupt_png_bmp_uris", f"<html><body>{imgs}<p>IMG_FUZZ_OK</p></body></html>".encode(), "IMG_FUZZ_OK")


def test_corrupt_http_gzip_fallback() -> None:
    print("[4/5] Testing corrupt HTTP Content-Encoding: gzip graceful fallback...")
    bad_payload = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff\xee\xdd\xcc\xbb\xaa" * 5

    class BadGzipHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(bad_payload)))
            self.end_headers()
            self.wfile.write(bad_payload)

    httpd = socketserver.TCPServer(("127.0.0.1", 0), BadGzipHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        r = subprocess.run([BROWSER, "--dump-layout", f"http://127.0.0.1:{port}/"], capture_output=True, timeout=6)
        assert r.returncode == 0, f"Corrupt gzip crashed rc={r.returncode}"
    finally:
        httpd.shutdown()
        httpd.server_close()
    print("  [PASS] Corrupt gzip HTTP response handled gracefully without crash!")


def test_10_live_https_sites() -> None:
    print("[5/5] Stress-testing 10 real live HTTPS websites (TLS 1.3 + X.509 + GZIP + HTML5/CSS)...")
    sites = [
        "https://example.com/",
        "https://news.ycombinator.com/",
        "https://en.wikipedia.org/wiki/AArch64",
        "https://en.wikipedia.org/wiki/ELF",
        "https://lite.cnn.com/",
        "https://lobste.rs/",
        "https://www.gnu.org/",
        "https://www.kernel.org/",
        "https://www.ietf.org/",
        "https://www.rfc-editor.org/",
    ]
    for url in sites:
        r = subprocess.run([BROWSER, "--dump-layout", url], capture_output=True, timeout=15)
        assert r.returncode == 0, f"Live site failed rc={r.returncode}: {url} | {r.stderr!r}"
        assert b"STATUS: 200" in r.stderr, f"Non-200 on {url}: {r.stderr!r}"
        print(f"  [PASS] {url:42s} -> {r.stderr.decode(errors='replace').strip()}")


if __name__ == "__main__":
    test_malformed_html_and_css()
    test_adversarial_js()
    test_corrupt_images()
    test_corrupt_http_gzip_fallback()
    test_10_live_https_sites()
    print("\nALL FUZZ & LIVE-WEB HARDENING TESTS PASSED!")
