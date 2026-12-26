#!/usr/bin/env python3
"""Stage 5K verification:
1. Pure AArch64 HTTP/1.1 POST (`<form method="post">`, `application/x-www-form-urlencoded`,
   exact `Content-Length` & URL-encoded body) in live raw X11!
2. Live raw X11 View-Source toggle (`u` key) on `https://example.com`!
"""

from __future__ import annotations
import http.server
import os
import shutil
import socketserver
import subprocess
import threading
import time
import urllib.parse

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


def test_live_x11_http_post_form() -> None:
    print("[1/2] Testing live raw X11 HTTP/1.1 POST <form method='post'> submission...")
    received = {}

    class PostHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            html = (
                "<!doctype html><html><head><title>AArch64 POST Form</title>"
                "<style>body{background-color:#0f172a;color:#e2e8f0}"
                ".box{background-color:#1e293b;border:2px solid #38bdf8;padding:18px;margin:16px;width:900px}"
                "h1{color:#38bdf8}</style></head><body><div class='box'>"
                "<h1>Pure AArch64 HTTP/1.1 POST Form</h1>"
                "<form action='/submit' method='post'>"
                "<input type='text' name='query' placeholder='Type POST payload...'>"
                "<input type='submit' value='Send POST'>"
                "</form></div></body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def do_POST(self):
            clen = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(clen).decode("utf-8", "replace")
            received["path"] = self.path
            received["ctype"] = self.headers.get("Content-Type", "")
            received["body"] = body
            q = urllib.parse.parse_qs(body).get("query", [""])[0]
            resp = (
                "<!doctype html><html><head><title>POST Received</title>"
                "<style>body{background-color:#0f172a;color:#e2e8f0}"
                ".ok{background-color:#064e3b;border:2px solid #34d399;padding:20px;margin:16px;width:900px}"
                "h1{color:#34d399}</style></head><body><div class='ok'>"
                "<h1>HTTP/1.1 POST Verified!</h1>"
                f"<p>Method: <b>POST</b> | Path: <code>{self.path}</code></p>"
                f"<p>Content-Type: <code>{received['ctype']}</code></p>"
                f"<p>Raw Body: <code>{body}</code></p>"
                f"<p>Decoded Query: <b>{q}</b></p>"
                "</div></body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    httpd = socketserver.TCPServer(("127.0.0.1", 0), PostHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    proc = subprocess.Popen(
        [BROWSER, f"http://127.0.0.1:{port}/"],
        env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        time.sleep(0.8)
        assert proc.poll() is None
        wid = subprocess.check_output(
            ["xdotool", "search", "--name", "AArch64 Pure Machine-Code"],
            env=ENV, text=True,
        ).strip().splitlines()[-1]
        subprocess.run(["xdotool", "windowraise", wid], env=ENV, check=False)
        subprocess.run(["xdotool", "windowfocus", "--sync", wid], env=ENV, check=False)
        time.sleep(0.2)

        # Click `<input name='query'>` inside .box (window-relative x=160, y=185)
        subprocess.run(["xdotool", "mousemove", "--window", wid, "160", "185"], env=ENV, check=True)
        time.sleep(0.1)
        subprocess.run(["xdotool", "click", "--window", wid, "1"], env=ENV, check=True)
        time.sleep(0.2)

        subprocess.run(["xdotool", "type", "--delay", "25", "AArch64 ELF64"], env=ENV, check=True)
        time.sleep(0.2)
        subprocess.run(["xdotool", "key", "Return"], env=ENV, check=True)
        time.sleep(0.8)

        assert received.get("path") == "/submit", f"Bad POST path: {received}"
        assert "application/x-www-form-urlencoded" in received.get("ctype", ""), f"Bad ctype: {received}"
        assert received.get("body") == "query=AArch64+ELF64", f"Bad POST body: {received}"

        shot = os.path.join(SHOT_DIR, "stage5k_x11_post_form_verified.png")
        xshot(shot)
        shutil.copy2(shot, os.path.join(HIVE_FILES, "mc-browser-stage5k_x11_post_form_verified.png"))

        subprocess.run(["xdotool", "key", "q"], env=ENV, check=False)
        rc = proc.wait(timeout=4)
        assert rc == 0, f"Expected exit 0, got {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
        httpd.shutdown()
        httpd.server_close()
    print(f"  [PASS] Live X11 HTTP/1.1 POST verified! Server received: {received}")


def test_live_view_source() -> None:
    print("[2/2] Testing live X11 View-Source toggle (`u` key) on https://example.com...")
    proc = subprocess.Popen(
        [BROWSER, "https://example.com"],
        env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        time.sleep(1.0)
        assert proc.poll() is None
        wid = subprocess.check_output(
            ["xdotool", "search", "--name", "AArch64 Pure Machine-Code"],
            env=ENV, text=True,
        ).strip().splitlines()[-1]
        subprocess.run(["xdotool", "windowraise", wid], env=ENV, check=False)
        subprocess.run(["xdotool", "windowfocus", "--sync", wid], env=ENV, check=False)
        time.sleep(0.2)

        shot_norm = "/tmp/vs_norm.png"
        xshot(shot_norm)

        subprocess.run(["xdotool", "key", "u"], env=ENV, check=True)
        time.sleep(0.35)
        shot_src = os.path.join(SHOT_DIR, "stage5k_x11_view_source.png")
        xshot(shot_src)
        shutil.copy2(shot_src, os.path.join(HIVE_FILES, "mc-browser-stage5k_x11_view_source.png"))
        assert open(shot_norm, "rb").read() != open(shot_src, "rb").read(), "View-Source did not toggle!"

        subprocess.run(["xdotool", "key", "u"], env=ENV, check=True)
        time.sleep(0.25)
        subprocess.run(["xdotool", "key", "q"], env=ENV, check=False)
        rc = proc.wait(timeout=4)
        assert rc == 0, f"Expected exit 0, got {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
        if os.path.exists("/tmp/vs_norm.png"):
            os.unlink("/tmp/vs_norm.png")
    print("  [PASS] Live X11 View-Source toggle (`u` key) verified!")


if __name__ == "__main__":
    test_live_x11_http_post_form()
    test_live_view_source()
    print("\nALL STAGE 5K HTTP POST + VIEW-SOURCE TESTS PASSED!")
