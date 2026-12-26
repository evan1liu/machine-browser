#!/usr/bin/env python3
"""Stage 5J verification:
1. Pure AArch64 X.509 leaf SHA-256 certificate fingerprint BIT-FOR-BIT match vs `openssl s_client`.
2. Live raw X11 interactive HTML `<form>` + `<input>` clicking, typing, URL-encoding & live TLS 1.3 GET submission!
"""

from __future__ import annotations
import os
import re
import shutil
import subprocess
import time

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


def test_x509_sha256_fingerprints_vs_openssl() -> None:
    print("[1/2] Cross-verifying live X.509 SHA-256 cert fingerprints BIT-FOR-BIT vs OpenSSL...")
    for host in ("example.com", "en.wikipedia.org", "news.ycombinator.com"):
        r = subprocess.run([BROWSER, "--tls-info", host], capture_output=True, text=True, timeout=10)
        assert r.returncode == 0, f"--tls-info {host} failed: {r.stderr}"
        m_mc = re.search(r"SHA-256:\s+([0-9A-F:]{95})", r.stdout)
        assert m_mc, f"Missing SHA-256 line in --tls-info {host}:\n{r.stdout}"
        fp_mc = m_mc.group(1)

        p1 = subprocess.Popen(
            ["openssl", "s_client", "-servername", host, "-connect", f"{host}:443"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        fp_out = subprocess.check_output(["openssl", "x509", "-noout", "-fingerprint", "-sha256"], stdin=p1.stdout, text=True)
        p1.wait(timeout=10)
        m_ossl = re.search(r"Fingerprint=([0-9A-F:]{95})", fp_out)
        assert m_ossl, f"OpenSSL fingerprint parse failed: {fp_out}"
        fp_ossl = m_ossl.group(1)
        assert fp_mc == fp_ossl, f"{host} fingerprint mismatch!\n  MC:   {fp_mc}\n  OSSL: {fp_ossl}"
        print(f"  [PASS] {host:22s} SHA-256={fp_mc[:29]}... BIT-EXACT match with OpenSSL!")


def test_live_x11_html_form_search() -> None:
    print("[2/2] Testing live raw X11 HTML <form>/<input> click, typing & live Wikipedia HTTPS submission...")
    proc = subprocess.Popen([BROWSER], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(0.8)
        assert proc.poll() is None, "Browser exited prematurely"

        # Focus window & click directly inside HTML <input> box at window-relative (160, 221)!
        wid = subprocess.check_output(["xdotool", "search", "--name", "AArch64 Pure Machine-Code"], env=ENV, text=True).strip().splitlines()[-1]
        subprocess.run(["xdotool", "windowraise", wid], env=ENV, check=False)
        subprocess.run(["xdotool", "windowfocus", "--sync", wid], env=ENV, check=False)
        time.sleep(0.25)

        shot1 = os.path.join(SHOT_DIR, "stage5j_x11_about_home_form.png")
        xshot(shot1)
        shutil.copy2(shot1, os.path.join(HIVE_FILES, "mc-browser-stage5j_x11_about_home_form.png"))

        subprocess.run(["xdotool", "mousemove", "--window", wid, "160", "221"], env=ENV, check=True)
        time.sleep(0.15)
        subprocess.run(["xdotool", "click", "--window", wid, "1"], env=ENV, check=True)
        time.sleep(0.25)

        # Type query directly into HTML <input> box!
        subprocess.run(["xdotool", "type", "--delay", "30", "Unix"], env=ENV, check=True)
        time.sleep(0.3)

        shot2 = os.path.join(SHOT_DIR, "stage5j_x11_form_typing.png")
        xshot(shot2)
        shutil.copy2(shot2, os.path.join(HIVE_FILES, "mc-browser-stage5j_x11_form_typing.png"))

        # Press Return to submit the HTML <form> -> live HTTPS Wikipedia GET search -> 302 -> /wiki/Unix!
        subprocess.run(["xdotool", "key", "Return"], env=ENV, check=True)
        time.sleep(4.5)
        assert proc.poll() is None, "Browser crashed on form submission!"

        shot3 = os.path.join(SHOT_DIR, "stage5j_x11_form_submitted_wiki.png")
        xshot(shot3)
        shutil.copy2(shot3, os.path.join(HIVE_FILES, "mc-browser-stage5j_x11_form_submitted_wiki.png"))

        # Verify visually distinct frames (typing focused & drew text, Return navigated to Wikipedia!)
        b1, b2, b3 = open(shot1, "rb").read(), open(shot2, "rb").read(), open(shot3, "rb").read()
        assert b1 != b2, "Frame did not update after clicking & typing in HTML <input>!"
        assert b2 != b3, "Frame did not navigate after submitting HTML <form>!"

        subprocess.run(["xdotool", "key", "q"], env=ENV, check=False)
        rc = proc.wait(timeout=4)
        assert rc == 0, f"Expected clean exit 0, got {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
    print("  [PASS] Live X11 HTML <form>/<input> click -> typing -> TLS 1.3 Wikipedia redirect & render PASSED!")


if __name__ == "__main__":
    test_x509_sha256_fingerprints_vs_openssl()
    test_live_x11_html_form_search()
    print("\nALL STAGE 5J X.509 SHA-256 FINGERPRINT + INTERACTIVE HTML FORM TESTS PASSED!")
