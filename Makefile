# Pure AArch64 Machine-Code Web Browser — Zero-Compiler / Zero-Linker Makefile
# Note: ZERO gcc, clang, ld, as, nasm, or libc are ever invoked!

PYTHON ?= python3

.PHONY: all build macos strip audit disassemble verify-elf benchmark tls-info clean

all: build

build:
	$(PYTHON) mc/build.py

macos:
	$(PYTHON) mc/build.py --macos

strip:
	$(PYTHON) mc/build.py --strip

verify-elf: browser
	@echo "=== ELF64 Header ==="
	readelf -h browser
	@echo "=== Program Headers (single W^X PT_LOAD, zero PT_INTERP/PT_DYNAMIC) ==="
	readelf -l browser
	@echo "=== Dynamic Section (must be empty) ==="
	readelf -d browser
	@echo "=== ldd (must be not a dynamic executable) ==="
	ldd browser || true
	@ls -la browser

disassemble: browser
	objdump -d browser | head -n 120

audit: browser
	$(PYTHON) tests/test_audit_all.py

benchmark: browser
	$(PYTHON) benchmarks/benchmark.py

tls-info: browser
	./browser --tls-info en.wikipedia.org

clean:
	rm -f browser.stripped
