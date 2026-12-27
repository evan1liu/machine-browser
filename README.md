# Pure AArch64 Machine-Code Web Browser (`./browser`)

A real, working, graphical, TLS 1.3-capable web browser constructed **completely in raw 32-bit AArch64 (ARMv8-A) binary machine code** and hand-crafted static ELF64 headers — **ZERO** C/Rust/Go/Python runtime, **ZERO** `libc`, **ZERO** `gcc`/`clang`/`ld`/`as`/`nasm`, **ZERO** OpenSSL, **ZERO** libpng/zlib, **ZERO** Xlib/GTK/SDL, and **ZERO** dynamic shared libraries.

- **Linux ELF64 (`./browser`):** **`65,496 bytes` (`63.96 KB`, `< 64 KB`)**, **`13,982`** hand-encoded ARMv8-A instructions, **`0`** shared libraries, raw Linux `svc #0` + raw X11R6 wire protocol + pure AArch64 TrueType quadratic-Bézier vector font rasterizer!
- **macOS Apple Silicon Mach-O (`./browser-macos` / `MachineBrowser.app`):** **`98,608 bytes` (`96.3 KB`, 16 KB Apple Silicon page-aligned)**, **`14,330`** hand-encoded ARMv8-A instructions, raw Darwin `svc #0x80` syscalls + direct `objc_msgSend` / `CoreGraphics` native **2× Retina HiDPI (`2560×1640`)** macOS `NSWindow` (`CALayer` `contentsScale=2.0` + `CGImage` `0x2006` blit, trackpad scroll, `Cmd+L`/`Cmd+F`/`Cmd+V`/`Cmd+Q`) — ZERO `clang`, ZERO `ld`, ZERO `Swift`, ZERO `WebKit`, ZERO `CoreText`!

---

## Visual Proof (Live Native Execution on Apple Silicon macOS & `aarch64` Linux)

| Native 2× Retina Apple Silicon Mach-O (`MachineBrowser.app`, `98,608 B`, TrueType Vector Fonts) | Pure AArch64 Modern CSS3 + Flexbox + Vector Typography (`https://agenticaiuw.com/`, `65,496 B` ELF64) |
|---|---|
| ![macOS 2x Retina Club Hero](screenshots/macos_retina_club_hero.png) | ![Modern CSS3 Hive Card](screenshots/stage5p_club_hive.png) |

| Native Apple Silicon macOS App (`MachineBrowser.app`, Live HTTPS Wikipedia, `0ms ren`) | Live HTTPS Wikimedia Baseline 4:2:0 JPEG ARM Silicon Photo + Aligned Table (`64,256 B` ELF64) |
|---|---|
| ![macOS Native Window](screenshots/macos_native_window_wiki.png) | ![Live JPEG ARM Die](screenshots/stage5m_https_jpeg_arm_die.png) |

| Built-in `about:home` (3-Column CSS Flexbox + Recursive JS + Live Search Form) | Live HTTPS Wikipedia AArch64 over `TLS_AES_128_GCM_SHA256` (`0x1301`) + Wikimedia PNG |
|---|---|
| ![about:home](screenshots/stage5j_x11_about_home_form.png) | ![Wikipedia AArch64 AES-128-GCM](screenshots/stage5l_https_wiki_aes128.png) |

| Live X11 Find-in-Page (`/` -> `Neon` -> `n` on Wikipedia AArch64) | Live HTTPS Hacker News (`TLS1.3` + `GZIP` + Perceptual Luma Contrast) |
|---|---|
| ![Find in Page](screenshots/stage5h_x11_find_neon_wiki.png) | ![Hacker News](screenshots/stage5g_https_hn_fixed.png) |

| Live HTML `<form>` Typing -> Live HTTPS Wikipedia Redirect (`Unix`) | Live X11 Green `TLS` Badge -> TLS 1.3 & X.509 Certificate Inspector (`0x1301`) |
|---|---|
| ![Form Submitted](screenshots/stage5j_x11_form_submitted_wiki.png) | ![TLS Cert Inspector](screenshots/stage5l_x11_cert_inspector.png) |

---

## Head-to-Head Benchmarks vs Headless Chromium

Measured on `badger-vm` (Linux `aarch64`, ARM Neoverse N1) against `Google Chrome for Testing 158.0.8127.18` using a custom **zero-libc static AArch64 `clone`+`execve`+`wait4`+`clock_gettime` harness** (eliminating Python fork RSS contamination) + live `/proc` PGID process-tree sampling for Chromium.

![Benchmark Dashboard](screenshots/benchmark_vs_chromium.png)

| Metric / Workload | `./browser` (Raw AArch64 MC) | Headless Chromium | Ratio |
|---|---:|---:|---:|
| **Standalone Binary Size** | **65,496 B** (`59,020 B` stripped) | 298,978,696 B (285.1 MB) | **4,565× smaller** |
| **Total Install Footprint** | **65,496 B** (1 file) | 429,096,960 B (409 MB) | **6,551× smaller** |
| **Dynamic Shared Libraries (`ldd`)** | **0** (static zero-libc) | 87 shared libraries | **Zero deps** |
| **Cold Start (`--version`)** | **0.26 ms** · **84 KB** RSS | 39.0 ms · 60 MB RSS | **150.1× faster · 729× less RAM** |
| **Local HTML5+CSS+PNG+JS (1280×820)** | **8.70 ms** · **4.1 MB** RSS | 1,576.7 ms · 1,402 MB RSS | **181.2× faster · 340× less RAM** |
| **Live HTTPS `example.com`** | **68.34 ms** · **4.0 MB** RSS | 1,708.3 ms · 1,422 MB RSS | **25.0× faster · 355× less RAM** |
| **Live HTTPS `news.ycombinator.com`** | **274.26 ms** · **4.1 MB** RSS | 1,961.5 ms · 1,441 MB RSS | **7.2× faster · 349× less RAM** |
| **Live HTTPS `en.wikipedia.org/wiki/AArch64`** | **389.79 ms** · **5.4 MB** RSS | 2,747.0 ms · 1,508 MB RSS | **7.0× faster · 281× less RAM** |

Full raw measurements: [`benchmarks/BENCHMARKS.md`](benchmarks/BENCHMARKS.md) · [`benchmarks/results.json`](benchmarks/results.json).

---

## Complete Feature Stack (100% Pure AArch64 Machine Code)

1. **Pure AArch64 Assembler-Free Opcode Emitter & Static ELF64 Builder (`mc/arch64.py`, `mc/elf64.py`, `mc/program.py`):**
   - Directly computes exact 32-bit ARMv8-A instruction words from ARM DDI 0487 bit-fields (`ADD/SUB`, `ADDS/SUBS`, `AND/ORR/EOR/BIC`, `LSL/LSR/ASR/ROR`, `MUL/UMULH/UDIV/SDIV/MSUB`, `LDR/STR/LDP/STP`, `B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ/RET`, `ADR/ADRP`, `CSEL/CSINC/CSNEG`, `UBFX/REV/REV16`, `SVC #0`).
   - Emits a single W^X `PT_LOAD` (`PF_R | PF_X`) static ELF64 at `0x400000` (`.text` at `0x400080`), plus optional `.symtab`/`.strtab` after `p_filesz` (0 bytes runtime RAM) and an auditable hex instruction manifest [`browser.manifest.txt`](browser.manifest.txt).
2. **Raw Syscall Networking (`mc/mod_net.py`):**
   - IPv4 parsing, `/etc/resolv.conf` nameserver discovery, raw UDP DNS A-record query & CNAME/compression-pointer parsing (with `1.1.1.1` fallback).
   - Raw TCP `connect` with `SO_RCVTIMEO`/`SO_SNDTIMEO`, HTTP/1.1 `GET` & `POST` (`application/x-www-form-urlencoded`), `Content-Length`, `Transfer-Encoding: chunked`, `Content-Encoding: gzip` auto-decompression, up to 8 `301/302/303/307/308` redirects, `file://`, and full RFC 3986 relative/protocol-relative/root-relative URL resolution.
3. **Pure AArch64 Cryptography & Dual-Cipher RFC 8446 §9.1 TLS 1.3 + X.509 (`mc/mod_crypto.py`, `mc/mod_tls.py`):**
   - **SHA-256** (FIPS 180-4), **HMAC-SHA256** (RFC 4231), **HKDF-Expand-Label** (RFC 8448), **X25519 Curve25519** 4-limb 64-bit Montgomery ladder (RFC 7748), **ChaCha20-Poly1305 AEAD** 3-limb 64-bit modular accumulator (RFC 8439), and **Pure Scalar AES-128-GCM** (FIPS 197 + NIST SP 800-38D GF(2^128) GHASH) — ALL verified BIT-FOR-BIT against official NIST/IETF KAT vectors!
   - Full **Dual-Cipher TLS 1.3** client offering both **`TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)** and RFC 8446 §9.1 mandatory **`TLS_AES_128_GCM_SHA256` (`0x1301`)** (selectable via `--tls-aes`), using kernel `getrandom` CSPRNG, SNI, ALPN `http/1.1`, streaming multi-record handshake reassembly, Server Finished verification, Client Finished MAC, NewSessionTicket skipping, and encrypted `close_notify`.
   - **ASN.1 DER X.509 leaf certificate parser:** extracts Issuer CN, Subject CN, walks all SubjectAltName `dNSName` entries, performs **RFC 6125 exact & single-label wildcard hostname verification**, and computes the **exact SHA-256 certificate fingerprint** (verified BIT-FOR-BIT against `openssl s_client`)!
4. **Pure AArch64 Compression & Inline Image Engine (`mc/mod_img.py`):**
   - Base64 decoder, full **RFC 1951 DEFLATE Inflate** (stored, fixed Huffman, dynamic Huffman + LZ77 sliding window), **RFC 1952 GZIP** (`FEXTRA`/`FNAME`/`FCOMMENT`/`FHCRC`).
   - Full **Baseline DCT JPEG decoder** (`SOF0`/`SOF1`, `DQT`, `DHT`, `DRI`, `SOS`, MSB-first `FF 00` unstuffing, Zigzag, 64-bit-safe separable integer 8×8 IDCT, BT.601 YCbCr->RGB for Grayscale / 4:4:4 / 4:2:2 / 4:2:0 — ZERO `libjpeg`!), **8-bit & 16-bit PNG decoder** (`IHDR`, `PLTE`, multi-`IDAT`, all 5 scanline filters, RGBA alpha-blending), **24/32-bit BMP decoder**, plus live remote `http://`/`https://` image fetching over TLS 1.3 with DNS host caching!
5. **Pure AArch64 Recursive JavaScript VM (`mc/mod_js.py`):**
   - Executes inline `<script>` blocks directly in raw AArch64: `var`/`let`/`const`, 64-bit integer arithmetic (`+ - * / %`), string concatenation, comparisons (`< <= > >= == != === !==`), `i++`/`i--`/`+=`/`-=`, `if`/`else`, `while`, `for`, **recursive user-defined `function name(p1, p2) { ... return expr; }` with lexical call-frame variable shadowing**, DOM bindings (`document.write`, `document.title`, `document.body.style.backgroundColor`), plus step budget (4096) & recursion-depth (20) safety guards.
6. **Modern CSS3 Cascade, HTML5 Tokenizer & Flexbox/Grid Layout Engine (`mc/mod_css.py`, `mc/mod_html.py`):**
   - External `<link rel="stylesheet">` fetching over TCP/TLS 1.3 & `file://`, `:root` CSS custom properties (`var(--name, fallback)`), `@layer` unwrapping, viewport-aware `@media` (`width>=`, `min-width`, `max-width`, `height<=`, rejecting `print`/`reduced`/`light`), full colors (`#RGB`/`#RGBA`/`#RRGGBB`/`#RRGGBBAA`, `rgb`/`rgba`, `color-mix`, `linear-gradient`, `light-dark`, `inherit`), CSS math (`clamp`/`min`/`max`/`calc`, `px`/`em`/`rem`/`vw`/`vh`/`svh`/`ch`/`%`), compound (`.a.b`), descendant (`A B`), child (`A > B`), and attribute (`[attr=val]`) selectors with 3-tier specificity cascade.
   - Full horizontal & vertical Flexbox (`flex-direction`, `justify-content: center/space-between/end`, `align-items: center/end`, `gap`, `inline-flex`, `min-height` vertical centering), shrink-to-fit pills, CSS Grid multi-column layout, `text-align: center/right`, `text-transform: uppercase/lowercase`, `list-style: none`, WCAG `.sr-only` clipping, `position: fixed/absolute`, scaled/rounded images, `#fragment` anchors, and interactive `<form>`/`<input>`.
7. **Pure AArch64 TrueType Quadratic-Bézier Vector Font Engine, 32bpp Rasterizer & Native GUI (`mc/mod_render.py`, `mc/mod_x11.py`, `mc/mod_macos.py`, `mc/font8x16.py`):**
   - Planar DEFLATE-packed TrueType quadratic-Bézier vector outlines (95 ASCII glyphs, 64 EM units, ~2.5 KB) inflated once at runtime by our own AArch64 `deflate_inflate`, rasterized on demand with an integer 4×4 supersampled non-zero winding scanline rasterizer, exact 2D subpixel Minkowski bold, 14° vector italic slant, continuous CSS `font-size` scaling, and a 256-slot direct-mapped arena glyph cache — **ZERO FreeType, ZERO CoreText, ZERO HarfBuzz!**
   - Native **2× Apple Silicon Retina HiDPI** rendering on macOS (`CALayer.contentsScale = 2.0`, 2560×1640 physical framebuffer), anti-aliased rounded rectangles (`border-radius` px & `%`) and partial/rounded borders, 2× box-filtered alpha-composited rounded image blitter, and dark-mode browser chrome.
   - Speaks **raw X11R6 binary wire protocol** directly over `/tmp/.X11-unix/X<N>` with `$XAUTHORITY` `MIT-MAGIC-COOKIE-1` authentication, striped `PutImage`, full mouse & keyboard event loop: clickable links, hover preview, mouse-wheel & arrow scrolling, editable URL bar (`l`), **clickable green `TLS` security badge / `c` key live TLS 1.3 & X.509 Certificate Inspector**, **interactive Find-in-Page (`/` + `n` with gold match highlighting)**, **interactive HTML `<form>`/`<input>` GET & POST submission**, **View-Source (`u`)**, and built-in `about:home`.

---

## Module Architecture & Exact Machine-Code Budget

| Module | Instructions | `.text` Bytes | `.rodata` Bytes | Functions | Responsibility |
|---|---:|---:|---:|---:|---|
| [`mc/mod_runtime.py`](mc/mod_runtime.py) | 485 | 1,940 B | 0 B | 22 | `_start`, 28 MB `mmap` arena, strings, math, `clock_ms`, `getrandom` |
| [`mc/mod_crypto.py`](mc/mod_crypto.py) | 1,438 | 5,752 B | 660 B | 28 | SHA-256, HMAC, HKDF, X25519, ChaCha20-Poly1305, Scalar AES-128-GCM |
| [`mc/mod_tls.py`](mc/mod_tls.py) | 1,147 | 4,588 B | 517 B | 12 | Dual-cipher RFC 8446 TLS 1.3 (`0x1303` + `0x1301`), X.509 & Inspector |
| [`mc/mod_net.py`](mc/mod_net.py) | 1,272 | 5,088 B | 438 B | 12 | UDP DNS, TCP, HTTP/1.1 GET/POST, chunked, gzip, redirects, URLs |
| [`mc/mod_img.py`](mc/mod_img.py) | 1,256 | 5,024 B | 358 B | 11 | Base64, RFC 1951 Inflate, RFC 1952 GZIP, PNG, BMP, remote fetch |
| [`mc/mod_js.py`](mc/mod_js.py) | 1,272 | 5,088 B | 114 B | 11 | Recursive JS VM (call frames, loops, conditionals, DOM bindings) |
| [`mc/mod_html.py`](mc/mod_html.py) | 3,087 | 12,348 B | 1,375 B | 19 | Table-driven HTML5 tokenizer, entities, CSS cascade, flexbox, forms |
| [`mc/mod_render.py`](mc/mod_render.py) | 1,077 | 4,308 B | 1,700 B | 7 | 8×16 bitmap font, 32bpp rasterizer, chrome, Find highlight, PPM |
| [`mc/mod_x11.py`](mc/mod_x11.py) | 1,142 | 4,568 B | 3,332 B | 7 | Raw X11R6 wire protocol GUI, Cert Inspector, Find, View-Source, Home |
| [`mc/build.py`](mc/build.py) (`browser_main`) | 217 | 868 B | 814 B | 1 | CLI dispatch (`--help`, `--version`, `--tls-aes`, `--tls-info`, `--dump-*`) |
| **Total (`./browser`)** | **12,393** | **49,572 B** | **9,308 B** | **130** | **`65,496 B` full ELF64 (`59,020 B` stripped, `0` dynamic libs)** |

---

## Usage, Controls & Audit Commands

```bash
# Build standalone static Linux ELF64 OR native Apple Silicon macOS Mach-O (ZERO gcc/clang/ld/as)
python3 mc/build.py           # emits ./browser (65,496 B <64 KB ELF64) + browser.manifest.txt
python3 mc/build.py --macos   # emits ./browser-macos (98,608 B 2x Retina Apple Silicon Mach-O)
python3 mc/build.py --strip   # emits ./browser.stripped (zero section headers)

# Verify strict static zero-dependency ELF64 binary & full disassembly
readelf -h browser            # ELF64, AArch64, ET_EXEC, Entry 0x400080
readelf -l browser            # Single R E PT_LOAD segment, ZERO PT_INTERP / PT_DYNAMIC
readelf -d browser            # "There is no dynamic section in this file."
ldd browser                   # "not a dynamic executable"
objdump -d browser            # 13,982 valid ARMv8-A instructions, 0 undefined/.inst

# Run the browser
./browser                                           # Interactive raw X11 GUI (about:home)
./browser https://en.wikipedia.org/wiki/AArch64     # Open live HTTPS page in raw X11
./browser --tls-info en.wikipedia.org               # Live TLS 1.3 ChaCha20 + X.509 + SHA-256 fp
./browser --tls-aes --tls-info en.wikipedia.org     # Live TLS 1.3 AES-128-GCM (0x1301) + X.509
./browser --tls-aes --dump-ppm out.ppm https://en.wikipedia.org/wiki/AArch64
./browser --dump-layout https://lite.cnn.com
./browser --dump-http https://example.com

# Run the 18-suite master audit (deterministic SHA-256 + ELF64/objdump + NIST/RFC KATs + live HTTPS + X11 GUI + fuzz)
python3 tests/test_audit_all.py

# Run head-to-head Chromium benchmarks
python3 benchmarks/benchmark.py
```

### Interactive Raw X11 Keyboard & Mouse Controls
- **Left Click:** Follow blue hyperlinks, click green **`TLS`** badge to inspect X.509 certificate, focus HTML `<input>` fields, click `Submit`, or use toolbar (`<`, `>`, `R`, URL bar, `GO`, `~` Home)
- **Scroll:** Mouse wheel, `Up`/`Down`, `j`/`k`, `PageUp`/`PageDown`, `Space`, `Home`/`End`
- **`c`:** Open live TLS 1.3 & X.509 Certificate Inspector (on HTTPS pages)
- **`l`:** Focus & edit URL address bar (`Return` to navigate, `Esc` to cancel)
- **`/` then `Return` / `n`:** Live Find-in-Page with gold substring highlighting and next-match scrolling (`Esc` clears highlight)
- **`u`:** Toggle live raw HTML View-Source mode
- **`BackSpace` / `Left`:** Navigate Back in history
- **`r`:** Reload current page
- **`q` / `Esc`:** Exit cleanly (`exit_group(0)`)

---

## Independent Verification Proof (`readelf` / `ldd`)

```text
ELF Header:
  Class:                             ELF64
  Type:                              EXEC (Executable file)
  Machine:                           AArch64
  Entry point address:               0x400080
  Number of program headers:         1

Program Headers:
  Type   Offset    VirtAddr  FileSiz   MemSiz    Flags  Align
  LOAD   0x000000  0x400000  0x00e68c  0x00e68c  R E    0x10000

There is no dynamic section in this file.
	not a dynamic executable
```
