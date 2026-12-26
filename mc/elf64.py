"""Hand-crafted standalone static AArch64 ELF64 binary builder.

Produces a zero-dependency static ET_EXEC ELF64 binary directly from raw
machine-code bytes and read-only data bytes — ZERO linker (`ld`), ZERO `libc`.
"""

from __future__ import annotations
import struct

BASE_VADDR = 0x400000
TEXT_OFFSET = 0x80  # 64-byte Elf64_Ehdr + 56-byte Elf64_Phdr + 8-byte align pad

# ELF64 constants
ELFMAG = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ELFOSABI_NONE = 0
ET_EXEC = 2
EM_AARCH64 = 183

PT_LOAD = 1
PF_X = 1
PF_W = 2
PF_R = 4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

STB_LOCAL = 0
STB_GLOBAL = 1
STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2


def _align(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def build_elf64(
    text_bytes: bytes,
    rodata_bytes: bytes,
    entry_offset: int,
    symbols: list[tuple[str, int, int, int, bool]] | None = None,
    include_sections: bool = True,
) -> tuple[bytes, dict[str, int]]:
    """Construct a complete standalone static AArch64 ELF64 executable.

    Args:
        text_bytes: Raw little-endian 32-bit AArch64 instructions.
        rodata_bytes: Read-only static data placed right after `.text` (16B aligned).
        entry_offset: Byte offset of `_start` inside `text_bytes`.
        symbols: Optional list of (name, vaddr, size, section_idx, is_func).
        include_sections: Emit `.text`/`.rodata`/`.shstrtab`(+`.symtab`/`.strtab`)
            after PT_LOAD so `objdump -d` disassembles with full labels while
            consuming 0 extra bytes of runtime RAM.

    Returns:
        (elf_bytes, layout_info)
    """
    text_off = TEXT_OFFSET
    text_vaddr = BASE_VADDR + text_off
    text_size = len(text_bytes)

    rodata_pad = _align(text_off + text_size, 16) - (text_off + text_size)
    rodata_off = text_off + text_size + rodata_pad
    rodata_vaddr = BASE_VADDR + rodata_off
    rodata_size = len(rodata_bytes)

    load_filesz = rodata_off + rodata_size
    entry_vaddr = text_vaddr + entry_offset

    # Single W^X PT_LOAD segment mapping ELF header + .text + .rodata as R+X.
    # All writable runtime memory is allocated cleanly via raw mmap() syscalls.
    phdr = struct.pack(
        "<IIQQQQQQ",
        PT_LOAD,        # p_type
        PF_R | PF_X,    # p_flags (strict W^X!)
        0,              # p_offset
        BASE_VADDR,     # p_vaddr
        BASE_VADDR,     # p_paddr
        load_filesz,    # p_filesz
        load_filesz,    # p_memsz
        0x10000,        # p_align (64KB safe for 4KB and 64KB aarch64 pages)
    )
    assert len(phdr) == 56

    payload = bytearray()
    payload.extend(b"\x00" * (TEXT_OFFSET - 64 - 56))  # 8-byte alignment pad
    payload.extend(text_bytes)
    payload.extend(b"\x00" * rodata_pad)
    payload.extend(rodata_bytes)

    shoff = 0
    shnum = 0
    shstrndx = 0
    trailing = bytearray()

    if include_sections:
        shstr = bytearray(b"\x00")

        def add_shstr(s: bytes) -> int:
            off = len(shstr)
            shstr.extend(s + b"\x00")
            return off

        n_text = add_shstr(b".text")
        n_rodata = add_shstr(b".rodata")
        n_shstrtab = add_shstr(b".shstrtab")
        has_syms = bool(symbols)
        if has_syms:
            n_symtab = add_shstr(b".symtab")
            n_strtab = add_shstr(b".strtab")

        cur = load_filesz

        # .shstrtab
        shstr_off = cur
        trailing.extend(shstr)
        cur += len(shstr)

        symtab_off = 0
        symtab_size = 0
        strtab_off = 0
        strtab_size = 0
        first_global = 1

        if has_syms:
            # Align symtab to 8 bytes
            pad = _align(cur, 8) - cur
            trailing.extend(b"\x00" * pad)
            cur += pad

            strtab = bytearray(b"\x00")

            def add_str(s: str) -> int:
                off = len(strtab)
                strtab.extend(s.encode("utf-8") + b"\x00")
                return off

            symtab_off = cur
            # Null symbol entry (24 bytes)
            sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
            # Global symbols (STB_GLOBAL)
            for name, vaddr, size, shndx, is_func in symbols:
                st_name = add_str(name)
                st_type = STT_FUNC if is_func else STT_OBJECT
                st_info = (STB_GLOBAL << 4) | st_type
                sym_entries.append(struct.pack("<IBBHQQ", st_name, st_info, 0, shndx, vaddr, size))
            symtab_bytes = b"".join(sym_entries)
            symtab_size = len(symtab_bytes)
            trailing.extend(symtab_bytes)
            cur += symtab_size

            strtab_off = cur
            strtab_size = len(strtab)
            trailing.extend(strtab)
            cur += strtab_size

        # Align section header table to 8 bytes
        pad = _align(cur, 8) - cur
        trailing.extend(b"\x00" * pad)
        cur += pad
        shoff = cur

        def pack_shdr(name: int, typ: int, flags: int, addr: int, off: int, size: int, link: int, info: int, align: int, entsize: int) -> bytes:
            return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, info, align, entsize)

        shdrs = [
            pack_shdr(0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
            pack_shdr(n_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_vaddr, text_off, text_size, 0, 0, 4, 0),
            pack_shdr(n_rodata, SHT_PROGBITS, SHF_ALLOC, rodata_vaddr, rodata_off, rodata_size, 0, 0, 16, 0),
            pack_shdr(n_shstrtab, SHT_STRTAB, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
        ]
        shstrndx = 3
        if has_syms:
            # Section 4 = .symtab (linked to section 5 = .strtab), Section 5 = .strtab
            shdrs.append(pack_shdr(n_symtab, SHT_SYMTAB, 0, 0, symtab_off, symtab_size, 5, first_global, 8, 24))
            shdrs.append(pack_shdr(n_strtab, SHT_STRTAB, 0, 0, strtab_off, strtab_size, 0, 0, 1, 0))
        shnum = len(shdrs)
        trailing.extend(b"".join(shdrs))

    ehdr = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        ELFMAG,
        ELFCLASS64,
        ELFDATA2LSB,
        EV_CURRENT,
        ELFOSABI_NONE,
        0,
        ET_EXEC,
        EM_AARCH64,
        EV_CURRENT,
        entry_vaddr,
        64,             # e_phoff
        shoff,          # e_shoff
        0,              # e_flags
        64,             # e_ehsize
        56,             # e_phentsize
        1,              # e_phnum
        64,             # e_shentsize
        shnum,          # e_shnum
        shstrndx,       # e_shstrndx
    )
    assert len(ehdr) == 64

    elf = bytes(ehdr) + phdr + bytes(payload) + bytes(trailing)
    info = {
        "base_vaddr": BASE_VADDR,
        "text_off": text_off,
        "text_vaddr": text_vaddr,
        "text_size": text_size,
        "rodata_off": rodata_off,
        "rodata_vaddr": rodata_vaddr,
        "rodata_size": rodata_size,
        "load_filesz": load_filesz,
        "entry_vaddr": entry_vaddr,
        "total_size": len(elf),
    }
    return elf, info
