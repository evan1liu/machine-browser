#!/usr/bin/env python3
"""Stage 2 verification suite:
1. Local HTTP/1.1 test server: Content-Length, Transfer-Encoding: chunked, 301/302 redirect chains
   (absolute & relative Location), 404 status, file:// loading.
2. URL resolution tests (absolute, protocol-relative //, root-relative /, directory-relative, query ?).
3. Live internet UDP DNS + TCP + HTTP/1.1 fetch of http://example.com!
"""

from __future__ import annotations
import http.server
import os
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER = os.path.join(ROOT, "browser")


class TestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path == "/plain":
            body = b"<html><body><h1>Hello Pure Machine Code</h1><p>Content-Length OK!</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/chunked":
            chunks = [b"<html><body>", b"<p>Chunk-1 ", b"Chunk-2 ", b"Chunk-3-END!</p>", b"</body></html>"]
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            for c in chunks:
                self.wfile.write(f"{len(c):x}\r\n".encode() + c + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/redir1":
            self.send_response(301)
            self.send_header("Location", "/dir/redir2")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        elif self.path == "/dir/redir2":
            self.send_response(302)
            self.send_header("Location", "final.html")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        elif self.path == "/dir/final.html":
            body = b"REDIRECT_CHAIN_SUCCESS"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"NOT FOUND"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)


def run_browser(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([BROWSER, *args], capture_output=True, text=True, timeout=15)


def test_url_resolution() -> None:
    cases = [
        ("http://example.com/a/b/c.html", "d.html",          "http://example.com/a/b/d.html"),
        ("http://example.com/a/b/c.html", "/root/x",         "http://example.com/root/x"),
        ("https://en.wikipedia.org/wiki/ARM", "//upload.wikimedia.org/img.png", "https://upload.wikimedia.org/img.png"),
        ("http://127.0.0.1:8080/a/b", "?q=1",                "http://127.0.0.1:8080/a/b?q=1"),
        ("http://example.com/a/b", "https://other.org/z",    "https://other.org/z"),
    ]
    for base, href, expected in cases:
        r = run_browser("--resolve", base, href)
        assert r.returncode == 0, f"resolve failed: {r.stderr}"
        got = r.stdout.strip()
        assert got == expected, f"resolve({base!r}, {href!r}) -> {got!r} != {expected!r}"
    print(f"[PASS] All {len(cases)} URL resolution cases verified!")


def test_local_http() -> None:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # 1. Content-Length over IPv4
        r = run_browser("--dump-http", f"http://127.0.0.1:{port}/plain")
        assert r.returncode == 0, r.stderr
        assert "STATUS: 200" in r.stderr, r.stderr
        assert "Content-Length OK!" in r.stdout, r.stdout

        # 2. Chunked Transfer-Encoding over localhost
        r = run_browser("--dump-http", f"http://localhost:{port}/chunked")
        assert r.returncode == 0, r.stderr
        assert r.stdout == "<html><body><p>Chunk-1 Chunk-2 Chunk-3-END!</p></body></html>", r.stdout

        # 3. Multi-hop 301 -> 302 relative redirect chain
        r = run_browser("--dump-http", f"http://127.0.0.1:{port}/redir1")
        assert r.returncode == 0, r.stderr
        assert "STATUS: 200" in r.stderr, r.stderr
        assert f"/dir/final.html" in r.stderr, r.stderr
        assert r.stdout == "REDIRECT_CHAIN_SUCCESS", r.stdout

        # 4. 404 status
        r = run_browser("--dump-http", f"http://127.0.0.1:{port}/missing")
        assert r.returncode == 0, r.stderr
        assert "STATUS: 404" in r.stderr, r.stderr
        assert r.stdout == "NOT FOUND", r.stdout

        print("[PASS] Local HTTP/1.1 tests (Content-Length, chunked, 301->302 redirects, 404) passed!")
    finally:
        srv.shutdown()
        srv.server_close()


def test_file_url() -> None:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".html", delete=False) as tf:
        tf.write("<h1>Local File Machine-Code Test</h1>")
        fpath = tf.name
    try:
        r = run_browser("--dump-http", f"file://{fpath}")
        assert r.returncode == 0, r.stderr
        assert r.stdout == "<h1>Local File Machine-Code Test</h1>", r.stdout
        print("[PASS] file:// local loading verified!")
    finally:
        os.unlink(fpath)


def test_live_http_example_com() -> None:
    r = run_browser("--dump-http", "http://example.com")
    assert r.returncode == 0, f"Live fetch failed: {r.stderr}"
    assert "STATUS: 200" in r.stderr, f"Expected 200, got: {r.stderr}"
    assert "Example Domain" in r.stdout, f"Unexpected body:\n{r.stdout[:300]}"
    print(f"[PASS] Live internet UDP DNS + TCP + HTTP/1.1 fetch of http://example.com succeeded! ({r.stderr.strip()})")


if __name__ == "__main__":
    subprocess.check_call([sys.executable, os.path.join(ROOT, "mc", "build.py")])
    test_url_resolution()
    test_local_http()
    test_file_url()
    test_live_http_example_com()
