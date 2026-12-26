# Benchmark Report: Pure AArch64 Machine-Code Browser vs Headless Chromium

Hardware: `badger-vm` Linux aarch64 (ARM Neoverse N1) | Chromium: `Google Chrome for Testing 158.0.8127.18`
Measurement harness: zero-libc static AArch64 `clone`+`execve`+`wait4`+`clock_gettime` runner (zero Python fork RSS bleed) + live `/proc` PGID tree sampling for Chromium.

## Footprint & Dependencies

| Metric | `./browser` (Raw AArch64 MC) | Headless Chromium | Ratio |
|---|---:|---:|---:|
| Standalone Binary Size | **64,208 B** (`58,557 B` stripped) | 298,978,696 B (285.1 MB) | **4,656x smaller** |
| Total Install Footprint | **64,208 B** (1 file) | 429,096,960 B (409 MB) | **6,683x smaller** |
| Dynamic Shared Libraries (`ldd`) | **0** (static zero-libc) | 87 shared libraries | **Zero deps** |
| Machine-Code Instructions | **12,580** 32-bit ARMv8-A words (118 funcs) | ~60M+ compiled instructions | — |

## Performance & Peak Memory (Median across runs)

| Workload | `./browser` Time | Chromium Time | Speedup | `./browser` Peak RSS | Chromium Peak RSS (Tree) | Memory Ratio |
|---|---:|---:|---:|---:|---:|---:|
| Cold Start (`--version` vs `--version`) | **0.27 ms** | 25.6 ms | **94.7x** | **84 KB** | 61,200 KB (60 MB) | **728.6x less** |
| Local HTML5+CSS+PNG+JS (1280×820) | **8.08 ms** | 1623.6 ms | **200.9x** | **4,224 KB (4.1 MB)** | 1,440,292 KB (1407 MB) | **341.0x less** |
| Live HTTPS `example.com` | **78.78 ms** | 2610.0 ms | **33.1x** | **4,096 KB (4.0 MB)** | 1,452,492 KB (1418 MB) | **354.6x less** |
| Live HTTPS `news.ycombinator.com` | **285.00 ms** | 2449.5 ms | **8.6x** | **4,224 KB (4.1 MB)** | 1,472,996 KB (1438 MB) | **348.7x less** |
| Live HTTPS `en.wikipedia.org/wiki/AArch64` | **505.02 ms** | 4451.9 ms | **8.8x** | **5,504 KB (5.4 MB)** | 1,539,484 KB (1503 MB) | **279.7x less** |
