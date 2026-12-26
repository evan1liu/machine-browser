# Benchmark Report: Pure AArch64 Machine-Code Browser vs Headless Chromium

Hardware: `badger-vm` Linux aarch64 (ARM Neoverse N1) | Chromium: `Google Chrome for Testing 158.0.8127.18`
Measurement harness: zero-libc static AArch64 `clone`+`execve`+`wait4`+`clock_gettime` runner (zero Python fork RSS bleed) + live `/proc` PGID tree sampling for Chromium.

## Footprint & Dependencies

| Metric | `./browser` (Raw AArch64 MC) | Headless Chromium | Ratio |
|---|---:|---:|---:|
| Standalone Binary Size | **65,496 B** (`59,020 B` stripped) | 298,978,696 B (285.1 MB) | **4,565x smaller** |
| Total Install Footprint | **65,496 B** (1 file) | 429,096,960 B (409 MB) | **6,551x smaller** |
| Dynamic Shared Libraries (`ldd`) | **0** (static zero-libc) | 87 shared libraries | **Zero deps** |
| Machine-Code Instructions | **12,393** 32-bit ARMv8-A words (130 funcs) | ~60M+ compiled instructions | — |

## Performance & Peak Memory (Median across runs)

| Workload | `./browser` Time | Chromium Time | Speedup | `./browser` Peak RSS | Chromium Peak RSS (Tree) | Memory Ratio |
|---|---:|---:|---:|---:|---:|---:|
| Cold Start (`--version` vs `--version`) | **0.26 ms** | 39.0 ms | **150.1x** | **84 KB** | 61,212 KB (60 MB) | **728.7x less** |
| Local HTML5+CSS+PNG+JS (1280×820) | **8.70 ms** | 1576.7 ms | **181.2x** | **4,224 KB (4.1 MB)** | 1,435,184 KB (1402 MB) | **339.8x less** |
| Live HTTPS `example.com` | **68.34 ms** | 1708.3 ms | **25.0x** | **4,096 KB (4.0 MB)** | 1,455,716 KB (1422 MB) | **355.4x less** |
| Live HTTPS `news.ycombinator.com` | **274.26 ms** | 1961.5 ms | **7.2x** | **4,224 KB (4.1 MB)** | 1,475,312 KB (1441 MB) | **349.3x less** |
| Live HTTPS `en.wikipedia.org/wiki/AArch64` | **389.79 ms** | 2747.0 ms | **7.0x** | **5,504 KB (5.4 MB)** | 1,543,876 KB (1508 MB) | **280.5x less** |
