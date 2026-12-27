#!/usr/bin/env python3
"""Live Interactive X11R6-to-Web Bridge for the Pure AArch64 Machine-Code Browser (`./browser`).

Zero external servers (no Xvfb, no x11vnc, no xdotool, no WebSocket libs):
Implements the exact minimal X11R6 binary wire protocol spoken by `./browser`
over a private Unix domain socket (`/tmp/.X11-unix/X<N>`):
  - Client -> Server: Setup, CreateWindow(1), ChangeProperty(18), CreateGC(55),
    MapWindow(8), PutImage(72 ZPixmap 32bpp stripes)
  - Server -> Client: Expose(12), KeyPress(2), ButtonPress(4), MotionNotify(6),
    ConfigureNotify(22)

Streams pixel-exact frames from `./browser`'s raw AArch64 framebuffer straight
to a dark-mode HTML5 `<canvas>` over HTTP/1.1 long-poll + POST events, so the
owner can interactively click links, scroll, inspect TLS 1.3 certs, search,
fill forms, and browse live HTTPS sites in the real 64 KB static ELF64 binary.
"""

from __future__ import annotations
import hashlib
import io
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROWSER_BIN = os.path.join(ROOT, "browser")

# X11 evdev keycode table matching mc/font8x16.py::build_x11_keymaps()
CHAR_TO_X11: dict[str, tuple[int, int]] = {}
_KEY_PAIRS = [
    (10, "1", "!"), (11, "2", "@"), (12, "3", "#"), (13, "4", "$"),
    (14, "5", "%"), (15, "6", "^"), (16, "7", "&"), (17, "8", "*"),
    (18, "9", "("), (19, "0", ")"), (20, "-", "_"), (21, "=", "+"),
    (24, "q", "Q"), (25, "w", "W"), (26, "e", "E"), (27, "r", "R"),
    (28, "t", "T"), (29, "y", "Y"), (30, "u", "U"), (31, "i", "I"),
    (32, "o", "O"), (33, "p", "P"), (34, "[", "{"), (35, "]", "}"),
    (38, "a", "A"), (39, "s", "S"), (40, "d", "D"), (41, "f", "F"),
    (42, "g", "G"), (43, "h", "H"), (44, "j", "J"), (45, "k", "K"),
    (46, "l", "L"), (47, ";", ":"), (48, "'", '"'), (49, "`", "~"),
    (51, "\\", "|"), (52, "z", "Z"), (53, "x", "X"), (54, "c", "C"),
    (55, "v", "V"), (56, "b", "B"), (57, "n", "N"), (58, "m", "M"),
    (59, ",", "<"), (60, ".", ">"), (61, "/", "?"), (65, " ", " "),
]
for _kc, _lo, _hi in _KEY_PAIRS:
    CHAR_TO_X11[_lo] = (_kc, 0)
    if _hi != _lo:
        CHAR_TO_X11[_hi] = (_kc, 1)

SPECIAL_TO_X11: dict[str, tuple[int, int]] = {
    "Escape": (9, 0),
    "Backspace": (22, 0),
    "Enter": (36, 0),
    " ": (65, 0),
    "Home": (110, 0),
    "ArrowUp": (111, 0),
    "PageUp": (112, 0),
    "ArrowLeft": (113, 0),
    "ArrowRight": (114, 0),
    "End": (115, 0),
    "ArrowDown": (116, 0),
    "PageDown": (117, 0),
}


def _pad4(n: int) -> int:
    return (n + 3) & ~3


def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = conn.recv(n - len(buf))
        except OSError:
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_rss_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def _binary_meta() -> tuple[int, str]:
    try:
        data = open(BROWSER_BIN, "rb").read()
        return len(data), hashlib.sha256(data).hexdigest()[:12]
    except OSError:
        return 0, ""


class MiniX11Session:
    """In-process X11R6 display server hosting one real `./browser` AArch64 process."""

    def __init__(self, display_num: int = 77) -> None:
        self.display_num = display_num
        self.sock_path = f"/tmp/.X11-unix/X{display_num}"
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)

        self.srv_sock: socket.socket | None = None
        self.client_conn: socket.socket | None = None
        self.proc: subprocess.Popen | None = None
        self.reader_thread: threading.Thread | None = None

        self.win_id = 0x00200001
        self.root_win = 0x00000100
        self.win_w = 1280
        self.win_h = 820
        self.fb = bytearray(self.win_w * self.win_h * 4)
        self.wm_name = "AArch64 Pure Machine-Code Web Browser"
        self.frame_seq = 0
        self.frame_png = b""
        self.frame_ms = 0.0
        self.ev_seq = 1
        self.tls_aes = False
        self.start_url = "about:home"
        self.closed = False

    def _build_setup_reply(self) -> bytes:
        vendor = b"AArch64-MC-Portal"
        vendor_pad = _pad4(len(vendor))
        # One pixmap format (depth=24, bpp=32, scanline_pad=32)
        fmt = struct.pack("<BBB5x", 24, 32, 32)
        # Depth=24 entry with 1 TrueColor VisualType (id=0x21, 24 bytes)
        visual = struct.pack(
            "<IBBHIII4x",
            0x00000021,  # visual_id
            4,           # TrueColor
            8,           # bits_per_rgb
            256,         # colormap_entries
            0x00FF0000,  # red_mask
            0x0000FF00,  # green_mask
            0x000000FF,  # blue_mask
        )
        depth = struct.pack("<BxH4x", 24, 1) + visual
        screen = struct.pack(
            "<IIIIIHHHHHHIBBBB",
            self.root_win,   # +0  root
            0x00000020,      # +4  default_colormap
            0x00FFFFFF,      # +8  white_pixel
            0x00000000,      # +12 black_pixel
            0,               # +16 current_input_masks
            self.win_w,      # +20 width_in_pixels
            self.win_h,      # +22 height_in_pixels
            338,             # +24 width_in_mm
            216,             # +26 height_in_mm
            1,               # +28 min_installed_maps
            1,               # +30 max_installed_maps
            0x00000021,      # +32 root_visual
            0,               # +36 backing_stores
            0,               # +37 save_unders
            24,              # +38 root_depth
            1,               # +39 allowed_depths_len
        ) + depth

        prefix = struct.pack(
            "<IIIIHHBBBBBBBB4x",
            12000000,        # +0  release_number
            0x00200000,      # +4  resource_id_base
            0x001FFFFF,      # +8  resource_id_mask
            0,               # +12 motion_buffer_size
            len(vendor),     # +16 vendor_len
            65535,           # +18 maximum_request_length
            1,               # +20 roots_len
            1,               # +21 pixmap_formats_len
            0,               # +22 image_byte_order
            0,               # +23 bitmap_bit_order
            32,              # +24 bitmap_scanline_unit
            32,              # +25 bitmap_scanline_pad
            8,               # +26 min_keycode
            255,             # +27 max_keycode
        )
        assert len(prefix) == 32
        body = prefix + vendor + b"\x00" * (vendor_pad - len(vendor)) + fmt + screen
        assert len(body) % 4 == 0
        hdr = struct.pack("<BBHHH", 1, 0, 11, 0, len(body) // 4)
        return hdr + body

    def _stop_locked(self) -> None:
        if self.client_conn is not None:
            try:
                self.client_conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.client_conn.close()
            except OSError:
                pass
            self.client_conn = None
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=1.5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None

    def start(self, url: str = "about:home", tls_aes: bool = False) -> None:
        with self.lock:
            self._stop_locked()
            self.start_url = url
            self.tls_aes = tls_aes
            self.win_w = 1280
            self.win_h = 820
            self.fb = bytearray(self.win_w * self.win_h * 4)

            if self.srv_sock is None:
                os.makedirs("/tmp/.X11-unix", exist_ok=True)
                try:
                    os.unlink(self.sock_path)
                except FileNotFoundError:
                    pass
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.bind(self.sock_path)
                os.chmod(self.sock_path, 0o666)
                s.listen(4)
                s.settimeout(5.0)
                self.srv_sock = s

            cmd = [BROWSER_BIN]
            if tls_aes:
                cmd.append("--tls-aes")
            if url:
                cmd.append(url)
            env = os.environ.copy()
            env["DISPLAY"] = f":{self.display_num}"
            env["XAUTHORITY"] = "/dev/null"

            proc = subprocess.Popen(
                cmd,
                cwd=ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.proc = proc

        # Accept the X11 Unix socket connection from ./browser
        try:
            conn, _ = self.srv_sock.accept()
            conn.settimeout(None)
        except OSError as e:
            raise RuntimeError(f"Timed out waiting for ./browser X11 connect: {e}")

        with self.lock:
            self.client_conn = conn
            self.reader_thread = threading.Thread(
                target=self._serve_client, args=(conn, proc), daemon=True
            )
            self.reader_thread.start()

    def _serve_client(self, conn: socket.socket, proc: subprocess.Popen) -> None:
        try:
            setup = _recv_exact(conn, 12)
            if not setup or setup[0] != ord("l"):
                return
            auth_name_len, auth_data_len = struct.unpack_from("<HH", setup, 6)
            extra = _pad4(auth_name_len) + _pad4(auth_data_len)
            if extra and _recv_exact(conn, extra) is None:
                return
            conn.sendall(self._build_setup_reply())

            while True:
                hdr = _recv_exact(conn, 4)
                if not hdr:
                    break
                opcode, detail, req_words = struct.unpack("<BBH", hdr)
                rem = req_words * 4 - 4
                if rem < 0:
                    break
                payload = _recv_exact(conn, rem) if rem > 0 else b""
                if payload is None:
                    break

                if opcode == 1 and len(payload) >= 20:  # CreateWindow
                    wid, _parent, _x, _y, w, h = struct.unpack_from("<IIhhhh", payload, 0)
                    with self.lock:
                        self.win_id = wid
                        if 320 <= w <= 1440 and 200 <= h <= 1400:
                            self.win_w, self.win_h = w, h
                            self.fb = bytearray(w * h * 4)

                elif opcode == 18 and len(payload) >= 20:  # ChangeProperty
                    atom, _type, _fmt, dlen = struct.unpack_from("<II B 3x I", payload, 4)
                    if atom == 39 and len(payload) >= 20 + dlen:
                        title = payload[20:20 + dlen].decode("utf-8", errors="replace")
                        with self.lock:
                            self.wm_name = title

                elif opcode == 72 and len(payload) >= 20:  # PutImage
                    t0 = time.monotonic()
                    _drawable, _gc, w, h, dst_x, dst_y = struct.unpack_from("<IIHHhh", payload, 0)
                    pix = payload[20:]
                    need = w * h * 4
                    if len(pix) >= need:
                        with self.lock:
                            if dst_y == 0 and (w != self.win_w or len(self.fb) < w * self.win_h * 4):
                                self.win_w = w
                                self.fb = bytearray(self.win_w * max(self.win_h, h) * 4)
                            if w == self.win_w and dst_x == 0 and dst_y >= 0:
                                end_y = dst_y + h
                                needed_fb = end_y * self.win_w * 4
                                if needed_fb > len(self.fb):
                                    self.fb.extend(b"\x00" * (needed_fb - len(self.fb)))
                                start_off = dst_y * self.win_w * 4
                                self.fb[start_off : start_off + need] = pix[:need]
                                # Last stripe is < 32 lines OR reaches current expected height
                                if h < 32 or end_y >= self.win_h:
                                    self.win_h = end_y
                                    img = Image.frombuffer(
                                        "RGB",
                                        (self.win_w, self.win_h),
                                        bytes(self.fb[: self.win_w * self.win_h * 4]),
                                        "raw",
                                        "BGRX",
                                        0,
                                        1,
                                    )
                                    out = io.BytesIO()
                                    img.save(out, format="PNG", compress_level=1)
                                    self.frame_png = out.getvalue()
                                    self.frame_seq += 1
                                    self.frame_ms = round((time.monotonic() - t0) * 1000.0, 2)
                                    self.cond.notify_all()
        except OSError:
            pass
        finally:
            with self.lock:
                if self.client_conn is conn:
                    self.client_conn = None
                self.cond.notify_all()

    def _send_x11_event(self, pkt: bytes) -> bool:
        assert len(pkt) == 32
        with self.lock:
            conn = self.client_conn
            if conn is None:
                return False
            try:
                conn.sendall(pkt)
                return True
            except OSError:
                return False

    def send_button(self, button: int, x: int, y: int) -> bool:
        with self.lock:
            self.ev_seq = (self.ev_seq + 1) & 0xFFFF
            seq, win, root = self.ev_seq, self.win_id, self.root_win
        pkt = struct.pack(
            "<BBHIIIIhhhhHBx",
            4, button, seq, int(time.monotonic() * 1000) & 0xFFFFFFFF,
            root, win, 0, x, y, x, y, 0, 1,
        )
        return self._send_x11_event(pkt)

    def send_motion(self, x: int, y: int) -> bool:
        with self.lock:
            self.ev_seq = (self.ev_seq + 1) & 0xFFFF
            seq, win, root = self.ev_seq, self.win_id, self.root_win
        pkt = struct.pack(
            "<BBHIIIIhhhhHBx",
            6, 0, seq, int(time.monotonic() * 1000) & 0xFFFFFFFF,
            root, win, 0, x, y, x, y, 0, 1,
        )
        return self._send_x11_event(pkt)

    def send_key(self, keycode: int, shift: int = 0) -> bool:
        with self.lock:
            self.ev_seq = (self.ev_seq + 1) & 0xFFFF
            seq, win, root = self.ev_seq, self.win_id, self.root_win
        pkt = struct.pack(
            "<BBHIIIIhhhhHBx",
            2, keycode & 0xFF, seq, int(time.monotonic() * 1000) & 0xFFFFFFFF,
            root, win, 0, 0, 0, 0, 0, shift & 0xFFFF, 1,
        )
        return self._send_x11_event(pkt)

    def send_configure(self, w: int, h: int) -> bool:
        w = max(480, min(1440, int(w)))
        h = max(360, min(1200, int(h)))
        with self.lock:
            if w == self.win_w and h == self.win_h:
                return True
            self.win_h = h
            self.ev_seq = (self.ev_seq + 1) & 0xFFFF
            seq, win = self.ev_seq, self.win_id
        pkt = struct.pack("<BBHIIIhhHHHB5x", 22, 0, seq, win, win, 0, 0, 0, w, h, 0, 0)
        return self._send_x11_event(pkt)

    def ensure_alive(self) -> None:
        with self.lock:
            alive = self.proc is not None and self.proc.poll() is None and self.client_conn is not None
            url, aes = self.start_url, self.tls_aes
        if not alive:
            self.start(url=url, tls_aes=aes)

    def status_dict(self) -> dict:
        bin_bytes, bin_sha = _binary_meta()
        with self.lock:
            pid = self.proc.pid if self.proc else 0
            alive = self.proc is not None and self.proc.poll() is None and self.client_conn is not None
            return {
                "alive": alive,
                "pid": pid,
                "rss_kb": _read_rss_kb(pid) if alive else 0,
                "bin_bytes": bin_bytes,
                "bin_sha256": bin_sha,
                "win_w": self.win_w,
                "win_h": self.win_h,
                "frame_seq": self.frame_seq,
                "frame_ms": self.frame_ms,
                "cipher": "AES-128-GCM" if self.tls_aes else "ChaCha20-Poly1305",
                "tls_aes": self.tls_aes,
                "wm_name": self.wm_name,
            }

    def wait_frame(self, after_seq: int, timeout: float = 12.0) -> tuple[int, bytes, dict]:
        deadline = time.monotonic() + timeout
        with self.lock:
            while self.frame_seq <= after_seq and not self.closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self.cond.wait(timeout=rem)
            seq = self.frame_seq
            png = self.frame_png
        return seq, png, self.status_dict()


SESSION = MiniX11Session(display_num=77)


PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AArch64 Pure Machine-Code Browser — Live Interactive Playground</title>
<style>
  :root {
    --bg: #080c14;
    --surface: #0f172a;
    --surface-2: #162033;
    --line: #1e293b;
    --line-strong: #334155;
    --fg: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --good: #34d399;
    --warn: #fbbf24;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; width: 100%; height: 100%;
    background: var(--bg); color: var(--fg);
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", system-ui, sans-serif;
    overflow: hidden;
    display: flex; flex-direction: column;
  }
  header {
    height: 44px; flex: 0 0 44px;
    background: var(--surface);
    border-bottom: 1px solid var(--line);
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 12px; gap: 10px;
    user-select: none;
  }
  .group { display: flex; align-items: center; gap: 6px; min-width: 0; }
  .brand {
    font-size: 13px; font-weight: 600; letter-spacing: -0.01em;
    color: var(--fg); white-space: nowrap; margin-right: 4px;
  }
  .dot {
    width: 8px; height: 8px; border-radius: 50%;
    background: var(--good); flex: 0 0 8px;
    box-shadow: 0 0 8px rgba(52,211,153,0.6);
  }
  .dot.dead { background: var(--warn); box-shadow: none; }
  button {
    appearance: none;
    background: var(--surface-2);
    color: var(--fg);
    border: 1px solid var(--line-strong);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background 120ms ease, border-color 120ms ease;
  }
  button:hover { background: #1e293b; border-color: #475569; }
  button:active { transform: translateY(0.5px); }
  button.primary {
    background: #0284c7; border-color: #0ea5e9; color: #ffffff;
  }
  button.primary:hover { background: #0369a1; }
  button.quiet {
    background: transparent; border-color: transparent; color: var(--muted);
    padding: 5px 8px;
  }
  button.quiet:hover { color: var(--fg); background: var(--surface-2); border-color: var(--line); }
  .stat {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, monospace;
    font-size: 11px; color: var(--muted);
    padding: 3px 7px; border-radius: 5px;
    background: rgba(15, 23, 42, 0.7);
    border: 1px solid var(--line);
    white-space: nowrap;
  }
  .stat b { color: var(--fg); font-weight: 600; }
  .stat.good b { color: var(--good); }
  .stage {
    flex: 1 1 auto; min-height: 0;
    display: flex; align-items: center; justify-content: center;
    padding: 8px;
    position: relative;
    background: var(--bg);
    overflow: hidden;
  }
  canvas {
    max-width: 100%; max-height: 100%;
    border-radius: 6px;
    border: 1px solid var(--line-strong);
    box-shadow: 0 12px 36px rgba(0, 0, 0, 0.55);
    outline: none;
    cursor: pointer;
    background: #0f172a;
  }
  canvas:focus { border-color: var(--accent); }
  .popover {
    position: absolute; top: 12px; right: 14px; z-index: 20;
    width: 300px; padding: 14px 16px;
    background: #0f172a; border: 1px solid var(--line-strong);
    border-radius: 10px; box-shadow: 0 18px 42px rgba(0,0,0,0.7);
    font-size: 12px; color: var(--fg);
    display: none;
  }
  .popover.open { display: block; }
  .popover h3 { margin: 0 0 8px 0; font-size: 13px; color: var(--accent); }
  .krow { display: flex; justify-content: space-between; padding: 4px 0; border-bottom: 1px solid var(--line); }
  .krow:last-child { border-bottom: none; }
  kbd {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px; padding: 1px 6px; border-radius: 4px;
    background: var(--surface-2); border: 1px solid var(--line-strong); color: var(--fg);
  }
  .toast {
    position: absolute; bottom: 18px; left: 50%; transform: translateX(-50%);
    background: rgba(15, 23, 42, 0.94); border: 1px solid var(--line-strong);
    color: var(--fg); font-size: 12px; padding: 6px 14px; border-radius: 999px;
    pointer-events: none; opacity: 0; transition: opacity 180ms ease;
  }
  .toast.show { opacity: 1; }
  @media (max-width: 980px) {
    .hide-sm { display: none; }
  }
</style>
</head>
<body>
<header>
  <div class="group">
    <span class="dot" id="dot"></span>
    <span class="brand">./browser</span>
    <button class="quiet" data-url="about:home">Home</button>
    <button class="quiet" data-url="https://en.wikipedia.org/wiki/AArch64#bodyContent">Wikipedia</button>
    <button class="quiet" data-url="https://news.ycombinator.com">Hacker News</button>
  </div>
  <div class="group">
    <span class="stat good" id="stBin"><b>64 KB</b> ELF64</span>
    <span class="stat" id="stRss"><b>-</b> MB RSS</span>
    <button id="btnCipher" title="Toggle TLS 1.3 cipher suite and reload">TLS: ChaCha20</button>
    <button class="quiet" id="btnHelp" title="Shortcuts &amp; process info">Keys</button>
    <button class="primary" id="btnRestart">Restart</button>
  </div>
</header>

<div class="stage" id="stage">
  <canvas id="screen" width="1280" height="820" tabindex="0"></canvas>
  <div class="popover" id="helpPop">
    <h3>Native AArch64 Browser Controls</h3>
    <div class="krow"><span>Native PID</span><kbd id="popPid">-</kbd></div>
    <div class="krow"><span>Click blue links &amp; inputs</span><span>Mouse</span></div>
    <div class="krow"><span>Scroll page</span><span>Wheel / <kbd>↑</kbd> <kbd>↓</kbd></span></div>
    <div class="krow"><span>Focus URL bar</span><kbd>l</kbd></div>
    <div class="krow"><span>Find in page / next hit</span><span><kbd>/</kbd> then <kbd>n</kbd></span></div>
    <div class="krow"><span>TLS 1.3 &amp; X.509 Inspector</span><span><kbd>c</kbd> or TLS badge</span></div>
    <div class="krow"><span>Toggle HTML View-Source</span><kbd>u</kbd></div>
    <div class="krow"><span>Back / Reload</span><span><kbd>Backspace</kbd> / <kbd>r</kbd></span></div>
    <div class="krow"><span>Paste into URL or input</span><span><kbd>⌘V</kbd> / <kbd>Ctrl+V</kbd></span></div>
  </div>
  <div class="toast" id="toast"></div>
</div>

<script>
const stage = document.getElementById('stage');
const canvas = document.getElementById('screen');
const ctx = canvas.getContext('2d');
const dot = document.getElementById('dot');
const stBin = document.getElementById('stBin');
const popPid = document.getElementById('popPid');
const stRss = document.getElementById('stRss');
const btnCipher = document.getElementById('btnCipher');
const btnHelp = document.getElementById('btnHelp');
const helpPop = document.getElementById('helpPop');
const toastEl = document.getElementById('toast');

let curSeq = 0;
let tlsAes = false;
let lastUrl = 'about:home';
let lastMoveTs = 0;
let toastTimer = null;

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('show'), 1800);
}

function toFbCoords(ev) {
  const r = canvas.getBoundingClientRect();
  const x = Math.round((ev.clientX - r.left) * (canvas.width / r.width));
  const y = Math.round((ev.clientY - r.top) * (canvas.height / r.height));
  return [Math.max(0, Math.min(canvas.width - 1, x)), Math.max(0, Math.min(canvas.height - 1, y))];
}

const API_BASE = (() => {
  const p = location.pathname || '/';
  if (p.endsWith('/')) return p;
  if (p.endsWith('.html')) return p.replace(/[^/]+$/, '');
  return p + '/';
})();

async function sendEvent(payload) {
  try {
    await fetch(API_BASE + 'api/event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch (_) {}
}

function updateStats(h) {
  const alive = h.get('X-Alive') !== '0';
  dot.classList.toggle('dead', !alive);
  const bytes = Number(h.get('X-Bin-Bytes') || 0);
  if (bytes > 0) stBin.innerHTML = '<b>' + bytes.toLocaleString() + ' B</b> ELF64';
  const pid = h.get('X-PID') || '-';
  popPid.textContent = pid;
  const rssKb = Number(h.get('X-RSS-KB') || 0);
  stRss.innerHTML = '<b>' + (rssKb / 1024).toFixed(1) + ' MB</b> RSS';
  const aes = h.get('X-TLS-AES') === '1';
  tlsAes = aes;
  btnCipher.textContent = aes ? 'TLS: AES-128-GCM' : 'TLS: ChaCha20';
}

async function pollFrames() {
  while (true) {
    try {
      const resp = await fetch(API_BASE + 'api/frame?seq=' + curSeq, { cache: 'no-store' });
      if (resp.ok) {
        const seq = Number(resp.headers.get('X-Frame-Seq') || 0);
        const w = Number(resp.headers.get('X-Win-W') || 1280);
        const h = Number(resp.headers.get('X-Win-H') || 820);
        updateStats(resp.headers);
        if (seq > 0 && resp.headers.get('Content-Type') === 'image/png') {
          const blob = await resp.blob();
          const bmp = await createImageBitmap(blob);
          if (canvas.width !== w || canvas.height !== h) {
            canvas.width = w;
            canvas.height = h;
          }
          ctx.drawImage(bmp, 0, 0);
          bmp.close();
          curSeq = seq;
        }
      } else {
        await new Promise(r => setTimeout(r, 400));
      }
    } catch (_) {
      dot.classList.add('dead');
      await new Promise(r => setTimeout(r, 700));
    }
  }
}

canvas.addEventListener('mousedown', (ev) => {
  ev.preventDefault();
  canvas.focus();
  helpPop.classList.remove('open');
  if (ev.button !== 0) return;
  const [x, y] = toFbCoords(ev);
  sendEvent({ type: 'click', x, y });
});

canvas.addEventListener('mousemove', (ev) => {
  const now = performance.now();
  if (now - lastMoveTs < 55) return;
  lastMoveTs = now;
  const [x, y] = toFbCoords(ev);
  sendEvent({ type: 'move', x, y });
});

canvas.addEventListener('wheel', (ev) => {
  ev.preventDefault();
  const [x, y] = toFbCoords(ev);
  sendEvent({ type: 'wheel', dir: ev.deltaY > 0 ? 5 : 4, x, y });
}, { passive: false });

canvas.addEventListener('keydown', (ev) => {
  if (ev.metaKey || ev.ctrlKey) {
    if (ev.key.toLowerCase() === 'l') {
      ev.preventDefault();
      sendEvent({ type: 'key', key: 'l', shift: false });
      return;
    }
    return; // Allow Cmd+V paste and browser shortcuts
  }
  if (ev.key === 'Shift' || ev.key === 'Alt' || ev.key === 'Meta' || ev.key === 'Control') return;
  ev.preventDefault();
  sendEvent({ type: 'key', key: ev.key, shift: ev.shiftKey });
});

window.addEventListener('paste', (ev) => {
  const text = (ev.clipboardData || window.clipboardData).getData('text');
  if (!text) return;
  ev.preventDefault();
  sendEvent({ type: 'type', text });
  showToast('Pasted ' + text.length + ' chars');
});

document.querySelectorAll('button[data-url]').forEach((btn) => {
  btn.addEventListener('click', () => {
    lastUrl = btn.dataset.url;
    curSeq = 0;
    sendEvent({ type: 'goto', url: lastUrl, tls_aes: tlsAes });
    canvas.focus();
    showToast('Loading ' + lastUrl);
  });
});

btnCipher.addEventListener('click', () => {
  tlsAes = !tlsAes;
  curSeq = 0;
  sendEvent({ type: 'goto', url: lastUrl, tls_aes: tlsAes });
  canvas.focus();
  showToast('Switched to TLS 1.3 ' + (tlsAes ? 'AES-128-GCM (0x1301)' : 'ChaCha20-Poly1305 (0x1303)'));
});

document.getElementById('btnRestart').addEventListener('click', () => {
  curSeq = 0;
  sendEvent({ type: 'goto', url: 'about:home', tls_aes: tlsAes });
  canvas.focus();
  showToast('Spawned fresh 64 KB ./browser process');
});

btnHelp.addEventListener('click', (ev) => {
  ev.stopPropagation();
  helpPop.classList.toggle('open');
});
document.addEventListener('click', (ev) => {
  if (!helpPop.contains(ev.target) && ev.target !== btnHelp) helpPop.classList.remove('open');
});

let resizeTimer = null;
function fitViewport() {
  const r = stage.getBoundingClientRect();
  const w = Math.max(540, Math.min(1440, Math.floor(r.width - 18)));
  const h = Math.max(380, Math.min(1200, Math.floor(r.height - 18)));
  if (w > 0 && h > 0 && (Math.abs(w - canvas.width) > 4 || Math.abs(h - canvas.height) > 4)) {
    sendEvent({ type: 'resize', w, h });
  }
}
new ResizeObserver(() => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(fitViewport, 120);
}).observe(stage);

canvas.focus();
pollFrames();
setTimeout(fitViewport, 150);
</script>
</body>
</html>
"""


class PortalHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return  # Keep logs quiet

    def _send_bytes(self, code: int, ctype: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html") or not path.endswith(("/api/status", "/api/frame", "api/status", "api/frame")):
            if path not in ("/", "/index.html", "") and not path.endswith("/"):
                self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain", b"Not Found")
                return
            SESSION.ensure_alive()
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", PORTAL_HTML.encode("utf-8"))
            return

        if path.endswith("api/status"):
            SESSION.ensure_alive()
            data = json.dumps(SESSION.status_dict()).encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "application/json", data)
            return

        if path.endswith("api/frame"):
            SESSION.ensure_alive()
            qs = parse_qs(parsed.query)
            try:
                after_seq = int(qs.get("seq", ["0"])[0])
            except ValueError:
                after_seq = 0
            seq, png, st = SESSION.wait_frame(after_seq=after_seq, timeout=12.0)
            hdrs = {
                "X-Frame-Seq": str(seq),
                "X-Win-W": str(st["win_w"]),
                "X-Win-H": str(st["win_h"]),
                "X-PID": str(st["pid"]),
                "X-RSS-KB": str(st["rss_kb"]),
                "X-Bin-Bytes": str(st["bin_bytes"]),
                "X-Alive": "1" if st["alive"] else "0",
                "X-TLS-AES": "1" if st["tls_aes"] else "0",
            }
            if png and seq > after_seq:
                self._send_bytes(HTTPStatus.OK, "image/png", png, hdrs)
            else:
                self._send_bytes(HTTPStatus.NO_CONTENT, "application/octet-stream", b"", hdrs)
            return

        self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain", b"Not Found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if not parsed.path.endswith("api/event"):
            self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain", b"Not Found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 65536))
            ev = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_bytes(HTTPStatus.BAD_REQUEST, "application/json", b'{"ok":false}')
            return

        etype = ev.get("type", "")
        if etype == "goto":
            url = str(ev.get("url", "about:home"))[:1024]
            tls_aes = bool(ev.get("tls_aes", False))
            SESSION.start(url=url, tls_aes=tls_aes)
        else:
            SESSION.ensure_alive()
            if etype == "click":
                SESSION.send_button(1, int(ev.get("x", 0)), int(ev.get("y", 0)))
            elif etype == "wheel":
                btn = 5 if int(ev.get("dir", 5)) == 5 else 4
                SESSION.send_button(btn, int(ev.get("x", 0)), int(ev.get("y", 0)))
            elif etype == "move":
                SESSION.send_motion(int(ev.get("x", 0)), int(ev.get("y", 0)))
            elif etype == "resize":
                SESSION.send_configure(int(ev.get("w", 1280)), int(ev.get("h", 820)))
            elif etype == "key":
                key = str(ev.get("key", ""))
                if key in SPECIAL_TO_X11:
                    kc, sh = SPECIAL_TO_X11[key]
                    SESSION.send_key(kc, sh)
                elif len(key) == 1 and key in CHAR_TO_X11:
                    kc, sh = CHAR_TO_X11[key]
                    SESSION.send_key(kc, sh)
            elif etype == "type":
                text = str(ev.get("text", ""))[:512]
                for ch in text:
                    if ch in CHAR_TO_X11:
                        kc, sh = CHAR_TO_X11[ch]
                        SESSION.send_key(kc, sh)
                        time.sleep(0.008)

        self._send_bytes(HTTPStatus.OK, "application/json", b'{"ok":true}')


def main() -> None:
    host = os.environ.get("PORTAL_HOST", "127.0.0.1")
    port = int(os.environ.get("PORTAL_PORT", "8788"))
    disp = int(os.environ.get("PORTAL_DISPLAY", "77"))
    global SESSION
    SESSION = MiniX11Session(display_num=disp)
    SESSION.start(url="about:home", tls_aes=False)

    srv = ThreadingHTTPServer((host, port), PortalHandler)
    srv.daemon_threads = True

    def _shutdown(_sig, _frame) -> None:
        SESSION.closed = True
        with SESSION.lock:
            SESSION._stop_locked()
            SESSION.cond.notify_all()
        os._exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(f"[machine-browser-portal] Serving live ./browser on http://{host}:{port} (X11 :{disp})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
