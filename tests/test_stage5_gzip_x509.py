#!/usr/bin/env python3
"""Stage 5G verification: Pure AArch64 RFC 1952 GZIP HTTP decompression + RFC 6125 X.509 Hostname Verification."""

from __future__ import annotations
import gzip
import http.server
import io
import os
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mc.arch64 import *
from mc.program import Program
from mc.mod_runtime import emit_runtime
from mc.mod_crypto import emit_crypto
from mc.mod_tls import emit_tls
from mc.mod_img import emit_img
from mc.mod_net import emit_net
from mc.state import ST_PTR_SCRATCH

BROWSER = os.path.join(ROOT, "browser")


def make_gzip_with_all_flags(payload: bytes) -> bytes:
    """Build a valid RFC 1952 gzip stream using FEXTRA + FNAME + FCOMMENT + FHCRC."""
    import zlib
    comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    raw_deflate = comp.compress(payload) + comp.flush()
    flg = 0x04 | 0x08 | 0x10 | 0x02  # FEXTRA | FNAME | FCOMMENT | FHCRC
    hdr = bytearray(b"\x1f\x8b\x08" + bytes([flg]) + b"\x00\x00\x00\x00\x00\x03")
    extra = b"MC\x02\x00OK"
    hdr += struct.pack("<H", len(extra)) + extra
    hdr += b"aarch64_test.html\x00"
    hdr += b"Pure AArch64 RFC 1952 test comment\x00"
    crc16 = zlib.crc32(hdr) & 0xFFFF
    hdr += struct.pack("<H", crc16)
    trailer = struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload) & 0xFFFFFFFF)
    return bytes(hdr) + raw_deflate + trailer


def test_gzip_decompress_unit() -> None:
    print("[1/3] Testing pure AArch64 RFC 1952 gzip_decompress (FEXTRA+FNAME+FCOMMENT+FHCRC + 80KB HTML)...")
    payload = (
        b"<!doctype html><html><head><title>Gzip Test</title></head><body>"
        + b"<p>Pure AArch64 machine-code RFC 1952 gzip decompression verified! 0123456789</p>\n" * 1000
        + b"</body></html>"
    )
    gz_std = gzip.compress(payload, compresslevel=9)
    gz_all = make_gzip_with_all_flags(payload)

    p = Program()
    emit_runtime(p, entry_fn="test_main")
    emit_net(p, has_tls=False, has_gzip=True)
    emit_img(p)

    lbl_gz1 = p.rodata(gz_std, align=8, dedup=False)
    lbl_gz2 = p.rodata(gz_all, align=8, dedup=False)
    lbl_exp = p.rodata(payload, align=8, dedup=False)

    with p.func("test_main"):
        p.prologue([X19, X20])
        # Use BUF_HTTP_BODY (4MB) as dst
        p.ldr(X19, STATE, 0x270)       # ST_PTR_HTTP_BODY

        # Case 1: standard gzip level 9
        p.adr(X0, lbl_gz1); p.mov_imm(X1, len(gz_std))
        p.mov(X2, X19); p.mov_imm(X3, 200000); p.bl("gzip_decompress")
        p.mov_imm(X1, len(payload)); p.cmp(X0, X1); p.bne(".fail1")
        p.mov(X0, X19); p.adr(X1, lbl_exp); p.mov_imm(X2, len(payload)); p.bl("memcmp")
        p.cbnz(X0, ".fail2")

        # Case 2: RFC 1952 gzip with FEXTRA + FNAME + FCOMMENT + FHCRC!
        p.mov(X0, X19); p.mov_imm(X1, 0); p.mov_imm(X2, len(payload)); p.bl("memset")
        p.adr(X0, lbl_gz2); p.mov_imm(X1, len(gz_all))
        p.mov(X2, X19); p.mov_imm(X3, 200000); p.bl("gzip_decompress")
        p.mov_imm(X1, len(payload)); p.cmp(X0, X1); p.bne(".fail3")
        p.mov(X0, X19); p.adr(X1, lbl_exp); p.mov_imm(X2, len(payload)); p.bl("memcmp")
        p.cbnz(X0, ".fail4")

        p.mov_imm(X0, 0); p.b(".done")
        p.label(".fail1"); p.mov_imm(X0, 1); p.b(".done")
        p.label(".fail2"); p.mov_imm(X0, 2); p.b(".done")
        p.label(".fail3"); p.mov_imm(X0, 3); p.b(".done")
        p.label(".fail4"); p.mov_imm(X0, 4)
        p.label(".done")
        p.epilogue([X19, X20])

    elf, _ = p.build(entry="_start", include_sections=False, include_symbols=False)
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(elf); path = tf.name
    os.chmod(path, 0o755)
    try:
        r = subprocess.run([path], capture_output=True)
        assert r.returncode == 0, f"gzip_decompress unit failed rc={r.returncode}"
    finally:
        os.unlink(path)
    print(f"  [PASS] Standard gzip ({len(gz_std)}B -> {len(payload)}B) & full-flag RFC 1952 ({len(gz_all)}B -> {len(payload)}B) matched BIT-FOR-BIT!")


def test_http_gzip_server() -> None:
    print("[2/3] Testing HTTP/1.1 Content-Encoding: gzip (Content-Length & chunked)...")
    html_body = (
        "<!doctype html><html><head><title>Gzip HTTP Verified</title></head>"
        "<body><h1>Gzipped Over HTTP/1.1</h1>"
        + "<p>Row data compressed via RFC 1952 gzip and decoded in pure AArch64!</p>" * 40
        + "</body></html>"
    ).encode()
    gz_body = gzip.compress(html_body, compresslevel=6)

    class GzipHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            assert "gzip" in self.headers.get("Accept-Encoding", "").lower()
            if self.path == "/gz-clen":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(gz_body)))
                self.end_headers()
                self.wfile.write(gz_body)
            elif self.path == "/gz-chunked":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                mid = len(gz_body) // 2
                for part in (gz_body[:mid], gz_body[mid:]):
                    self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")

    httpd = socketserver.TCPServer(("127.0.0.1", 0), GzipHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        for ep in ("/gz-clen", "/gz-chunked"):
            r = subprocess.run([BROWSER, "--dump-http", f"http://127.0.0.1:{port}{ep}"], capture_output=True)
            assert r.returncode == 0, f"{ep} failed: {r.stderr.decode()}"
            assert r.stdout == html_body, f"{ep} body mismatch: got {len(r.stdout)} vs {len(html_body)}"
            print(f"  [PASS] {ep}: {len(gz_body)}B wire -> {len(r.stdout)}B exact HTML match!")
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_rfc6125_hostname_matching() -> None:
    print("[3/3] Testing RFC 6125 tls_match_hostname edge cases + live --tls-info verification...")
    cases = [
        ("example.com", "example.com", 1),
        ("EXAMPLE.COM", "example.com", 1),
        ("en.wikipedia.org", "*.wikipedia.org", 1),
        ("lite.cnn.com", "*.CNN.COM", 1),
        ("a.b.wikipedia.org", "*.wikipedia.org", 0),  # single-label wildcard ONLY!
        ("wikipedia.org", "*.wikipedia.org", 0),      # apex must NOT match *.domain
        (".wikipedia.org", "*.wikipedia.org", 0),     # empty leading label must NOT match
        ("evil-wikipedia.org", "*.wikipedia.org", 0),
        ("news.ycombinator.com", "example.com", 0),
    ]
    p = Program()
    emit_runtime(p, entry_fn="test_main")
    emit_crypto(p)
    emit_tls(p)

    lbls = [(p.cstr(h), p.cstr(pat), exp) for h, pat, exp in cases]
    with p.func("test_main"):
        p.prologue([X19])
        for idx, (lh, lp, exp) in enumerate(lbls):
            p.adr(X0, lh); p.adr(X1, lp); p.bl("tls_match_hostname")
            p.cmp_imm(X0, exp); p.bne(f".fail_{idx}")
        p.mov_imm(X0, 0); p.b(".done")
        for idx in range(len(lbls)):
            p.label(f".fail_{idx}")
            p.mov_imm(X0, idx + 1); p.b(".done")
        p.label(".done")
        p.epilogue([X19])

    elf, _ = p.build(entry="_start", include_sections=False, include_symbols=False)
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(elf); path = tf.name
    os.chmod(path, 0o755)
    try:
        r = subprocess.run([path], capture_output=True)
        assert r.returncode == 0, f"RFC 6125 case #{r.returncode - 1} failed: {cases[r.returncode - 1]}"
    finally:
        os.unlink(path)
    print(f"  [PASS] All {len(cases)} RFC 6125 exact/wildcard/negative hostname cases passed!")

    for host in ("example.com", "news.ycombinator.com", "en.wikipedia.org", "lite.cnn.com"):
        r = subprocess.run([BROWSER, "--tls-info", host], capture_output=True, text=True)
        assert r.returncode == 0, f"--tls-info {host} failed: {r.stderr}"
        assert "VERIFIED (RFC 6125)" in r.stdout, f"{host} not verified:\n{r.stdout}"
        print(f"  [PASS] Live --tls-info {host}: VERIFIED (RFC 6125)")


if __name__ == "__main__":
    test_gzip_decompress_unit()
    test_http_gzip_server()
    test_rfc6125_hostname_matching()
    print("\nALL STAGE 5G GZIP + RFC 6125 X.509 TESTS PASSED!")
