# Benchmark Report: Pure AArch64 Machine-Code Browser vs Headless Chromium

Hardware: `badger-vm` Linux aarch64 (ARM Neoverse N1) | Chromium: `Google Chrome for Testing 158.0.8127.18`
Measurement harness: zero-libc static AArch64 `clone`+`execve`+`wait4`+`clock_gettime` runner (zero Python fork RSS bleed) + live `/proc` PGID tree sampling for Chromium.

## Footprint & Dependencies

| Metric | `./browser` (Raw AArch64 MC) | Headless Chromium | Ratio |
|---|---:|---:|---:|
| Standalone Binary Size | **65,456 B** (`59,679 B` stripped) | 298,978,696 B (285.1 MB) | **4,568x smaller** |
| Total Install Footprint | **65,456 B** (1 file) | 429,096,960 B (409 MB) | **6,556x smaller** |
| Dynamic Shared Libraries (`ldd`) | **0** (static zero-libc) | 87 shared libraries | **Zero deps** |
| Machine-Code Instructions | **12,631** 32-bit ARMv8-A words (119 funcs) | ~60M+ compiled instructions | — |

## Performance & Peak Memory (Median across runs)

| Workload | `./browser` Time | Chromium Time | Speedup | `./browser` Peak RSS | Chromium Peak RSS (Tree) | Memory Ratio |
|---|---:|---:|---:|---:|---:|---:|
| Cold Start (`--version` vs `--version`) | **0.66 ms** | 39.4 ms | **59.8x** | **84 KB** | 61,212 KB (60 MB) | **728.7x less** |
| Local HTML5+CSS+PNG+JS (1280×820) | **6.82 ms** | 1509.1 ms | **221.3x** | **4,224 KB (4.1 MB)** | 1,439,880 KB (1406 MB) | **340.9x less** |
| Live HTTPS `example.com` | **67.34 ms** | 1452.1 ms | **21.6x** | **4,096 KB (4.0 MB)** | 1,461,520 KB (1427 MB) | **356.8x less** |
| Live HTTPS `news.ycombinator.com` | **269.38 ms** | 1829.0 ms | **6.8x** | **4,224 KB (4.1 MB)** | 1,469,720 KB (1435 MB) | **347.9x less** |
| Live HTTPS `en.wikipedia.org/wiki/AArch64` | **356.66 ms** | 2503.8 ms | **7.0x** | **5,504 KB (5.4 MB)** | 1,551,080 KB (1515 MB) | **281.8x less** |
