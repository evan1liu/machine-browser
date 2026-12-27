"""Hand-crafted Apple Silicon ARM64 Mach-O executable builder (ZERO clang, ZERO ld, ZERO as!)."""
from __future__ import annotations
import struct

MACHO_BASE = 0x100000000
MACHO_PAGE = 0x4000       # 16 KB Apple Silicon page size
MACHO_TEXT_OFF = 0x1000   # Leaves 4 KB for Mach-O header + load commands


def _align(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def _pad8(b: bytes) -> bytes:
    return b + b"\x00" * ((8 - len(b) % 8) % 8)


def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def build_macho64(
    text_bytes: bytes,
    rodata_bytes: bytes,
    entry_offset: int,
    dylibs: list[str],
    imports: list[tuple[int, str]],
) -> tuple[bytes, dict[str, int]]:
    """Construct a complete native Apple Silicon ARM64 Mach-O executable directly from raw words."""
    text_off = MACHO_TEXT_OFF
    text_vaddr = MACHO_BASE + text_off
    rodata_off = _align(text_off + len(text_bytes), 16)
    rodata_vaddr = MACHO_BASE + rodata_off
    text_seg_size = _align(rodata_off + len(rodata_bytes), MACHO_PAGE)

    data_off = text_seg_size
    data_vaddr = MACHO_BASE + data_off
    got_size = max(8, len(imports) * 8)
    data_seg_size = MACHO_PAGE

    link_off = data_off + data_seg_size
    link_vaddr = MACHO_BASE + link_off

    # Build LC_DYLD_INFO_ONLY bind opcodes binding each import into __DATA.__got[idx*8]
    bops = bytearray()
    for idx, (dylib_ord, sym) in enumerate(imports):
        bops.append(0x10 | (dylib_ord & 0x0F))       # BIND_OPCODE_SET_DYLIB_ORDINAL_IMM
        bops.append(0x40)                            # BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM
        bops.extend(sym.encode("ascii") + b"\x00")
        bops.append(0x51)                            # BIND_OPCODE_SET_TYPE_IMM (POINTER)
        bops.append(0x72)                            # BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB (seg 2 = __DATA)
        bops.extend(_uleb128(idx * 8))
        bops.append(0x90)                            # BIND_OPCODE_DO_BIND
    bops.append(0x00)                                # BIND_OPCODE_DONE
    bind_blob = _pad8(bytes(bops))
    link_vmsize = _align(max(1, len(bind_blob)), MACHO_PAGE)

    # Segments: 0=__PAGEZERO, 1=__TEXT, 2=__DATA, 3=__LINKEDIT
    lc_pz = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__PAGEZERO", 0, MACHO_BASE, 0, 0, 0, 0, 0, 0)
    s_text = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", text_vaddr, len(text_bytes), text_off, 2, 0, 0, 0x80000400, 0, 0, 0)
    s_const = struct.pack("<16s16sQQIIIIIIII", b"__const", b"__TEXT", rodata_vaddr, len(rodata_bytes), rodata_off, 4, 0, 0, 0, 0, 0, 0)
    lc_text = struct.pack("<II16sQQQQIIII", 0x19, 72 + 160, b"__TEXT", MACHO_BASE, text_seg_size, 0, text_seg_size, 5, 5, 2, 0) + s_text + s_const
    s_got = struct.pack("<16s16sQQIIIIIIII", b"__got", b"__DATA", data_vaddr, got_size, data_off, 3, 0, 0, 0, 0, 0, 0)
    lc_data = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__DATA", data_vaddr, data_seg_size, data_off, data_seg_size, 3, 3, 1, 0) + s_got
    lc_link = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__LINKEDIT", link_vaddr, link_vmsize, link_off, len(bind_blob), 1, 1, 0, 0)

    dyl = _pad8(b"/usr/lib/dyld\x00")
    lc_dylinker = struct.pack("<III", 0x0E, 12 + len(dyl), 12) + dyl
    lc_dylibs = []
    for path in dylibs:
        pb = _pad8(path.encode("ascii") + b"\x00")
        lc_dylibs.append(struct.pack("<IIIIII", 0x0C, 24 + len(pb), 24, 2, 0x00010000, 0x00010000) + pb)

    lcs = [
        lc_pz, lc_text, lc_data, lc_link, lc_dylinker, *lc_dylibs,
        struct.pack("<IIQQ", 0x80000028, 24, text_off + entry_offset, 0),             # LC_MAIN
        struct.pack("<IIIIII", 0x32, 24, 1, 0x000F0000, 0x000F0000, 0),               # LC_BUILD_VERSION (macOS 15)
        struct.pack("<IIIIIIIIIIII", 0x80000022, 48, 0, 0, link_off, len(bind_blob), 0, 0, 0, 0, 0, 0),  # LC_DYLD_INFO_ONLY
        struct.pack("<IIIIII", 0x02, 24, 0, 0, 0, 0),                                 # LC_SYMTAB
    ]
    lc_blob = b"".join(lcs)
    assert 32 + len(lc_blob) <= MACHO_TEXT_OFF, "Mach-O load commands exceed MACHO_TEXT_OFF"
    mh = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(lcs), len(lc_blob), 0x00200085, 0)

    buf = bytearray(link_off + len(bind_blob))
    buf[0:32] = mh
    buf[32 : 32 + len(lc_blob)] = lc_blob
    buf[text_off : text_off + len(text_bytes)] = text_bytes
    buf[rodata_off : rodata_off + len(rodata_bytes)] = rodata_bytes
    buf[link_off : link_off + len(bind_blob)] = bind_blob

    info = {
        "base_vaddr": MACHO_BASE,
        "text_off": text_off,
        "text_vaddr": text_vaddr,
        "text_size": len(text_bytes),
        "rodata_off": rodata_off,
        "rodata_vaddr": rodata_vaddr,
        "rodata_size": len(rodata_bytes),
        "data_vaddr": data_vaddr,
        "entry_vaddr": text_vaddr + entry_offset,
        "total_size": len(buf),
    }
    return bytes(buf), info
