"""AArch64 pure machine-code program builder, label resolver & manifest emitter.

Every emitted instruction is stored directly as a raw 32-bit AArch64 machine word
with PC-relative fixups resolved directly into binary instruction fields.
"""

from __future__ import annotations
import struct
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from .arch64 import (
    Reg, X0, X1, X2, X3, X4, X5, X6, X7, X8, X16, X17,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, XZR, WZR, SP, FP, LR,
    encode_bitmask_imm,
    enc_add_imm, enc_adds_imm, enc_sub_imm, enc_subs_imm,
    enc_movn, enc_movz, enc_movk,
    enc_and_imm, enc_orr_imm, enc_eor_imm, enc_ands_imm,
    enc_lsl_imm, enc_lsr_imm, enc_asr_imm, enc_ubfx, enc_sbfx, enc_bfi,
    enc_extr, enc_ror_imm, enc_adr, enc_adrp,
    enc_add_reg, enc_adds_reg, enc_sub_reg, enc_subs_reg, enc_add_sub_ext,
    enc_adc, enc_adcs, enc_sbc, enc_sbcs,
    enc_and_reg, enc_bic_reg, enc_orr_reg, enc_orn_reg,
    enc_eor_reg, enc_eon_reg, enc_ands_reg, enc_bics_reg,
    enc_udiv, enc_sdiv, enc_lslv, enc_lsrv, enc_asrv, enc_rorv,
    enc_rbit, enc_rev16, enc_rev32, enc_rev, enc_clz,
    enc_madd, enc_msub, enc_mul, enc_umulh, enc_smulh, enc_umaddl,
    enc_csel, enc_csinc, enc_csinv, enc_csneg, enc_cset, enc_csetm,
    enc_b, enc_bl, enc_b_cond, enc_cbz, enc_tbz,
    enc_br, enc_blr, enc_ret, enc_svc, enc_brk, enc_nop, enc_scvtf_dx, enc_fcvtzs_xd,
    enc_ldr_str_uimm, enc_ldr_str_simm, enc_ldr_str_reg, enc_ldp_stp, enc_ldr_lit,
)
from .elf64 import BASE_VADDR, TEXT_OFFSET, build_elf64
from .macho64 import MACHO_BASE, MACHO_PAGE, MACHO_TEXT_OFF, build_macho64

_LINUX_TO_DARWIN_SYS = {
    56: 463, 57: 6, 63: 3, 64: 4, 93: 1, 94: 1,
    198: 97, 203: 98, 206: 133, 207: 29, 208: 105, 222: 197,
}


@dataclass
class Fixup:
    word_index: int
    kind: str       # 'b', 'bl', 'b_cond', 'cbz', 'cbnz', 'tbz', 'tbnz', 'adr', 'ldr_lit'
    target: str
    extra: tuple = ()


class Program:
    """Direct AArch64 32-bit machine-code emitter and ELF64 image assembler."""

    def __init__(self, target: str = "linux") -> None:
        self.target: str = target
        self.words: list[int] = []
        self.comments: dict[int, str] = {}
        self.text_labels: dict[str, int] = {}       # label -> byte offset in .text
        self.rodata_buf: bytearray = bytearray()
        self.rodata_labels: dict[str, int] = {}     # label -> byte offset in .rodata
        self.rodata_sizes: dict[str, int] = {}
        self._rodata_dedup: dict[tuple[bytes, int], str] = {}
        self.fixups: list[Fixup] = []
        self.functions: list[tuple[str, int, int]] = []  # (name, start_off, end_off)
        self.imports: list[tuple[int, str]] = []    # (dylib_ord, sym) for Mach-O __got
        self._import_map: dict[tuple[int, str], int] = {}
        self._cur_func: str | None = None
        self._auto_id: int = 0
        self._used_save_pairs: set[int] = set()
        self._save_emitted: bool = False

    @property
    def pc(self) -> int:
        """Current byte offset in `.text`."""
        return len(self.words) * 4

    def emit(self, word: int, note: str | None = None) -> int:
        idx = len(self.words)
        self.words.append(word & 0xFFFFFFFF)
        if note:
            self.comments[idx] = note
        return idx

    def _resolve_local(self, name: str) -> str:
        if name.startswith("."):
            if not self._cur_func:
                raise ValueError(f"Local label {name!r} used outside func()")
            return f"{self._cur_func}{name}"
        return name

    def label(self, name: str) -> str:
        full = self._resolve_local(name)
        if full in self.text_labels or full in self.rodata_labels:
            raise ValueError(f"Duplicate label: {full}")
        self.text_labels[full] = self.pc
        return full

    def fresh(self, prefix: str = "L") -> str:
        self._auto_id += 1
        base = f"{self._cur_func}." if self._cur_func else ""
        return f"{base}{prefix}_{self._auto_id}"

    @contextmanager
    def func(self, name: str) -> Iterator[None]:
        if self._cur_func is not None:
            raise RuntimeError(f"Nested func {name!r} inside {self._cur_func!r}")
        self._cur_func = name
        start = self.pc
        self.label(name)
        try:
            yield
        finally:
            end = self.pc
            self.functions.append((name, start, end))
            self._cur_func = None

    # ------------------------------------------------------------------
    # Read-only data helpers (.rodata)
    # ------------------------------------------------------------------

    def rodata(self, data: bytes, align: int = 8, name: str | None = None, dedup: bool = True) -> str:
        if dedup and name is None and (data, align) in self._rodata_dedup:
            return self._rodata_dedup[(data, align)]
        rem = len(self.rodata_buf) % align
        if rem:
            self.rodata_buf.extend(b"\x00" * (align - rem))
        off = len(self.rodata_buf)
        self.rodata_buf.extend(data)
        if name is None:
            self._auto_id += 1
            name = f"__ro_{self._auto_id}"
        if name in self.rodata_labels or name in self.text_labels:
            raise ValueError(f"Duplicate rodata label: {name}")
        self.rodata_labels[name] = off
        self.rodata_sizes[name] = len(data)
        if dedup and (data, align) not in self._rodata_dedup:
            self._rodata_dedup[(data, align)] = name
        return name

    def cstr(self, s: str | bytes, name: str | None = None) -> str:
        raw = s.encode("utf-8") if isinstance(s, str) else s
        if not raw.endswith(b"\x00"):
            raw += b"\x00"
        return self.rodata(raw, align=1, name=name, dedup=(name is None))

    def bytes_const(self, b: bytes, align: int = 8, name: str | None = None) -> str:
        return self.rodata(b, align=align, name=name, dedup=(name is None))

    # ------------------------------------------------------------------
    # Data Processing — Immediate & Helpers
    # ------------------------------------------------------------------

    def movz(self, rd: Reg, imm16: int, shift: int = 0) -> None:
        self.emit(enc_movz(rd, imm16, shift))

    def movn(self, rd: Reg, imm16: int, shift: int = 0) -> None:
        self.emit(enc_movn(rd, imm16, shift))

    def movk(self, rd: Reg, imm16: int, shift: int = 0) -> None:
        self.emit(enc_movk(rd, imm16, shift))

    def mov_imm(self, rd: Reg, val: int) -> None:
        """Emit minimal 1-4 instruction sequence loading any 32/64-bit integer."""
        bits = rd.bits
        mask = (1 << bits) - 1
        uval = val & mask

        # Fast path: single MOVZ
        chunks = [(uval >> s) & 0xFFFF for s in range(0, bits, 16)]
        nz_chunks = [i for i, c in enumerate(chunks) if c != 0]
        if len(nz_chunks) == 0:
            self.movz(rd, 0, 0)
            return
        if len(nz_chunks) == 1:
            i = nz_chunks[0]
            self.movz(rd, chunks[i], i * 16)
            return

        # Single MOVN (if inverted value has <= 1 non-zero 16-bit chunk)
        inv = (~uval) & mask
        inv_chunks = [(inv >> s) & 0xFFFF for s in range(0, bits, 16)]
        inv_nz = [i for i, c in enumerate(inv_chunks) if c != 0]
        if len(inv_nz) == 0:
            self.movn(rd, 0, 0)
            return
        if len(inv_nz) == 1:
            i = inv_nz[0]
            self.movn(rd, inv_chunks[i], i * 16)
            return

        # Single ORR logical immediate (1 instruction!)
        try:
            zr = XZR if bits == 64 else WZR
            self.emit(enc_orr_imm(rd, zr, uval))
            return
        except ValueError:
            pass

        # General multi-chunk MOVZ/MOVN + MOVK
        if len(inv_nz) < len(nz_chunks):
            first = inv_nz[0]
            self.movn(rd, inv_chunks[first], first * 16)
            for i in inv_nz[1:]:
                self.movk(rd, chunks[i], i * 16)
        else:
            first = nz_chunks[0]
            self.movz(rd, chunks[first], first * 16)
            for i in nz_chunks[1:]:
                self.movk(rd, chunks[i], i * 16)

    def mov(self, rd: Reg, rn: Reg) -> None:
        if rd.is_sp or rn.is_sp:
            self.emit(enc_add_imm(rd, rn, 0))
        else:
            zr = XZR if rd.bits == 64 else WZR
            self.emit(enc_orr_reg(rd, zr, rn))

    def mvn(self, rd: Reg, rm: Reg) -> None:
        zr = XZR if rd.bits == 64 else WZR
        self.emit(enc_orn_reg(rd, zr, rm))

    def add_imm(self, rd: Reg, rn: Reg, imm: int) -> None:
        if imm < 0:
            self.sub_imm(rd, rn, -imm)
            return
        if imm <= 0xFFF:
            self.emit(enc_add_imm(rd, rn, imm, False))
        elif (imm & 0xFFF) == 0 and (imm >> 12) <= 0xFFF:
            self.emit(enc_add_imm(rd, rn, imm >> 12, True))
        elif imm <= 0xFFFFFF:
            self.emit(enc_add_imm(rd, rn, imm >> 12, True))
            self.emit(enc_add_imm(rd, rd, imm & 0xFFF, False))
        else:
            raise ValueError(f"add_imm {imm} exceeds 24-bit range; load into temp reg")

    def sub_imm(self, rd: Reg, rn: Reg, imm: int) -> None:
        if imm < 0:
            self.add_imm(rd, rn, -imm)
            return
        if imm <= 0xFFF:
            self.emit(enc_sub_imm(rd, rn, imm, False))
        elif (imm & 0xFFF) == 0 and (imm >> 12) <= 0xFFF:
            self.emit(enc_sub_imm(rd, rn, imm >> 12, True))
        elif imm <= 0xFFFFFF:
            self.emit(enc_sub_imm(rd, rn, imm >> 12, True))
            self.emit(enc_sub_imm(rd, rd, imm & 0xFFF, False))
        else:
            raise ValueError(f"sub_imm {imm} exceeds 24-bit range; load into temp reg")

    def adds_imm(self, rd: Reg, rn: Reg, imm12: int, shift12: bool = False) -> None:
        self.emit(enc_adds_imm(rd, rn, imm12, shift12))

    def subs_imm(self, rd: Reg, rn: Reg, imm12: int, shift12: bool = False) -> None:
        self.emit(enc_subs_imm(rd, rn, imm12, shift12))

    def cmp_imm(self, rn: Reg, imm: int) -> None:
        zr = XZR if rn.bits == 64 else WZR
        if imm < 0:
            self.cmn_imm(rn, -imm)
        elif imm <= 0xFFF:
            self.emit(enc_subs_imm(zr, rn, imm, False))
        elif (imm & 0xFFF) == 0 and (imm >> 12) <= 0xFFF:
            self.emit(enc_subs_imm(zr, rn, imm >> 12, True))
        else:
            raise ValueError(f"cmp_imm {imm} out of 12-bit/shifted range")

    def cmn_imm(self, rn: Reg, imm12: int) -> None:
        zr = XZR if rn.bits == 64 else WZR
        self.emit(enc_adds_imm(zr, rn, imm12, False))

    def and_imm(self, rd: Reg, rn: Reg, imm: int) -> None:
        self.emit(enc_and_imm(rd, rn, imm))

    def orr_imm(self, rd: Reg, rn: Reg, imm: int) -> None:
        self.emit(enc_orr_imm(rd, rn, imm))

    def eor_imm(self, rd: Reg, rn: Reg, imm: int) -> None:
        self.emit(enc_eor_imm(rd, rn, imm))

    def ands_imm(self, rd: Reg, rn: Reg, imm: int) -> None:
        self.emit(enc_ands_imm(rd, rn, imm))

    def tst_imm(self, rn: Reg, imm: int) -> None:
        zr = XZR if rn.bits == 64 else WZR
        self.emit(enc_ands_imm(zr, rn, imm))

    def lsl_imm(self, rd: Reg, rn: Reg, shift: int) -> None:
        self.emit(enc_lsl_imm(rd, rn, shift))

    def lsr_imm(self, rd: Reg, rn: Reg, shift: int) -> None:
        self.emit(enc_lsr_imm(rd, rn, shift))

    def asr_imm(self, rd: Reg, rn: Reg, shift: int) -> None:
        self.emit(enc_asr_imm(rd, rn, shift))

    def ror_imm(self, rd: Reg, rn: Reg, shift: int) -> None:
        self.emit(enc_ror_imm(rd, rn, shift))

    def extr(self, rd: Reg, rn: Reg, rm: Reg, lsb: int) -> None:
        self.emit(enc_extr(rd, rn, rm, lsb))

    def ubfx(self, rd: Reg, rn: Reg, lsb: int, width: int) -> None:
        self.emit(enc_ubfx(rd, rn, lsb, width))

    def sbfx(self, rd: Reg, rn: Reg, lsb: int, width: int) -> None:
        self.emit(enc_sbfx(rd, rn, lsb, width))

    def bfi(self, rd: Reg, rn: Reg, lsb: int, width: int) -> None:
        self.emit(enc_bfi(rd, rn, lsb, width))

    def uxtb(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_ubfx(rd, rn, 0, 8))

    def uxth(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_ubfx(rd, rn, 0, 16))

    def sxtb(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_sbfx(rd, rn, 0, 8))

    def sxth(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_sbfx(rd, rn, 0, 16))

    def sxtw(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_sbfx(rd, rn, 0, 32))

    # ------------------------------------------------------------------
    # Data Processing — Register
    # ------------------------------------------------------------------

    def add(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        if rd.is_sp or rn.is_sp:
            self.emit(enc_add_sub_ext(0, 0, rd, rn, rm, "uxtx" if rm.bits == 64 else "uxtw", amount))
        else:
            self.emit(enc_add_reg(rd, rn, rm, shift, amount))

    def adds(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_adds_reg(rd, rn, rm, shift, amount))

    def sub(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        if rd.is_sp or rn.is_sp:
            self.emit(enc_add_sub_ext(1, 0, rd, rn, rm, "uxtx" if rm.bits == 64 else "uxtw", amount))
        else:
            self.emit(enc_sub_reg(rd, rn, rm, shift, amount))

    def subs(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_subs_reg(rd, rn, rm, shift, amount))

    def cmp(self, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        zr = XZR if rn.bits == 64 else WZR
        self.emit(enc_subs_reg(zr, rn, rm, shift, amount))

    def cmn(self, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        zr = XZR if rn.bits == 64 else WZR
        self.emit(enc_adds_reg(zr, rn, rm, shift, amount))

    def neg(self, rd: Reg, rm: Reg) -> None:
        zr = XZR if rd.bits == 64 else WZR
        self.emit(enc_sub_reg(rd, zr, rm))

    def negs(self, rd: Reg, rm: Reg) -> None:
        zr = XZR if rd.bits == 64 else WZR
        self.emit(enc_subs_reg(rd, zr, rm))

    def adc(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_adc(rd, rn, rm))

    def adcs(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_adcs(rd, rn, rm))

    def sbc(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_sbc(rd, rn, rm))

    def sbcs(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_sbcs(rd, rn, rm))

    def and_(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_and_reg(rd, rn, rm, shift, amount))

    def bic(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_bic_reg(rd, rn, rm, shift, amount))

    def orr(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_orr_reg(rd, rn, rm, shift, amount))

    def orn(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_orn_reg(rd, rn, rm, shift, amount))

    def eor(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_eor_reg(rd, rn, rm, shift, amount))

    def eon(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_eon_reg(rd, rn, rm, shift, amount))

    def ands(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_ands_reg(rd, rn, rm, shift, amount))

    def bics(self, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        self.emit(enc_bics_reg(rd, rn, rm, shift, amount))

    def tst(self, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> None:
        zr = XZR if rn.bits == 64 else WZR
        self.emit(enc_ands_reg(zr, rn, rm, shift, amount))

    def lsl(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_lslv(rd, rn, rm))

    def lsr(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_lsrv(rd, rn, rm))

    def asr(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_asrv(rd, rn, rm))

    def ror(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_rorv(rd, rn, rm))

    def udiv(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_udiv(rd, rn, rm))

    def sdiv(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_sdiv(rd, rn, rm))

    def mul(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_mul(rd, rn, rm))

    def madd(self, rd: Reg, rn: Reg, rm: Reg, ra: Reg) -> None:
        self.emit(enc_madd(rd, rn, rm, ra))

    def msub(self, rd: Reg, rn: Reg, rm: Reg, ra: Reg) -> None:
        self.emit(enc_msub(rd, rn, rm, ra))

    def umulh(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_umulh(rd, rn, rm))

    def smulh(self, rd: Reg, rn: Reg, rm: Reg) -> None:
        self.emit(enc_smulh(rd, rn, rm))

    def umaddl(self, rd: Reg, wn: Reg, wm: Reg, xa: Reg) -> None:
        self.emit(enc_umaddl(rd, wn, wm, xa))

    def rev(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_rev(rd, rn))

    def rev32(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_rev32(rd, rn))

    def rev16(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_rev16(rd, rn))

    def clz(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_clz(rd, rn))

    def rbit(self, rd: Reg, rn: Reg) -> None:
        self.emit(enc_rbit(rd, rn))

    def csel(self, rd: Reg, rn: Reg, rm: Reg, cond: str) -> None:
        self.emit(enc_csel(rd, rn, rm, cond))

    def csinc(self, rd: Reg, rn: Reg, rm: Reg, cond: str) -> None:
        self.emit(enc_csinc(rd, rn, rm, cond))

    def csinv(self, rd: Reg, rn: Reg, rm: Reg, cond: str) -> None:
        self.emit(enc_csinv(rd, rn, rm, cond))

    def csneg(self, rd: Reg, rn: Reg, rm: Reg, cond: str) -> None:
        self.emit(enc_csneg(rd, rn, rm, cond))

    def cset(self, rd: Reg, cond: str) -> None:
        self.emit(enc_cset(rd, cond))

    def csetm(self, rd: Reg, cond: str) -> None:
        self.emit(enc_csetm(rd, cond))

    # ------------------------------------------------------------------
    # PC-Relative Addressing & Branches
    # ------------------------------------------------------------------

    def adr(self, rd: Reg, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "adr", self._resolve_local(label), (rd,)))

    def ldr_lit(self, rt: Reg, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "ldr_lit", self._resolve_local(label), (rt,)))

    def b(self, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "b", self._resolve_local(label)))

    def bl(self, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "bl", self._resolve_local(label)))

    def b_cond(self, cond: str, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "b_cond", self._resolve_local(label), (cond,)))

    def beq(self, label: str) -> None: self.b_cond("eq", label)
    def bne(self, label: str) -> None: self.b_cond("ne", label)
    def blt(self, label: str) -> None: self.b_cond("lt", label)
    def ble(self, label: str) -> None: self.b_cond("le", label)
    def bgt(self, label: str) -> None: self.b_cond("gt", label)
    def bge(self, label: str) -> None: self.b_cond("ge", label)
    def blo(self, label: str) -> None: self.b_cond("lo", label)
    def bls(self, label: str) -> None: self.b_cond("ls", label)
    def bhi(self, label: str) -> None: self.b_cond("hi", label)
    def bhs(self, label: str) -> None: self.b_cond("hs", label)
    def bcc(self, label: str) -> None: self.b_cond("cc", label)
    def bcs(self, label: str) -> None: self.b_cond("cs", label)
    def bmi(self, label: str) -> None: self.b_cond("mi", label)
    def bpl(self, label: str) -> None: self.b_cond("pl", label)

    def cbz(self, rt: Reg, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "cbz", self._resolve_local(label), (rt,)))

    def cbnz(self, rt: Reg, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "cbnz", self._resolve_local(label), (rt,)))

    def tbz(self, rt: Reg, bit: int, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "tbz", self._resolve_local(label), (rt, bit)))

    def tbnz(self, rt: Reg, bit: int, label: str) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "tbnz", self._resolve_local(label), (rt, bit)))

    def br(self, rn: Reg) -> None:
        self.emit(enc_br(rn))

    def blr(self, rn: Reg) -> None:
        self.emit(enc_blr(rn))

    def ret(self, rn: Reg = LR) -> None:
        self.emit(enc_ret(rn))

    def svc(self, imm16: int = 0) -> None:
        self.emit(enc_svc(imm16))

    def brk(self, imm16: int = 0) -> None:
        self.emit(enc_brk(imm16))

    def nop(self) -> None:
        self.emit(enc_nop())

    def scvtf_dx(self, dd: int, rn: Reg) -> None:
        self.emit(enc_scvtf_dx(dd, rn))

    def fcvtzs_xd(self, rd: Reg, dn: int) -> None:
        self.emit(enc_fcvtzs_xd(rd, dn))

    def import_sym(self, dylib_ord: int, sym: str) -> int:
        key = (dylib_ord, sym)
        if key not in self._import_map:
            self._import_map[key] = len(self.imports) * 8
            self.imports.append(key)
        return self._import_map[key]

    def call_import(self, got_off: int) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "adrp_got", "__GOT__", (X16,)))
        self.ldr(X16, X16, got_off)
        self.blr(X16)

    def load_import(self, rd: Reg, got_off: int) -> None:
        idx = self.emit(0)
        self.fixups.append(Fixup(idx, "adrp_got", "__GOT__", (rd,)))
        self.ldr(rd, rd, got_off)

    def syscall(self, nr: int) -> None:
        """Emit raw OS syscall (Linux `mov x8; svc #0` or Darwin `mov x16; svc #0x80` + -errno)."""
        if self.target == "darwin":
            dnr = _LINUX_TO_DARWIN_SYS[nr]
            lbl_ok = self.fresh("sysok")
            self.movz(X16, dnr)
            self.svc(0x80)
            self.blo(lbl_ok)  # skip neg when Carry clear (success); labeled for outliner safety!
            self.neg(X0, X0)
            self.label(lbl_ok)
        else:
            self.movz(X8, nr)
            self.svc(0)

    # ------------------------------------------------------------------
    # Loads & Stores
    # ------------------------------------------------------------------

    def ldr(self, rt: Reg, rn: Reg, offset: int = 0) -> None:
        size = 3 if rt.bits == 64 else 2
        if offset < 0 or (offset & ((1 << size) - 1)) != 0:
            self.emit(enc_ldr_str_simm(size, 0b01, 0b00, rt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(size, 0b01, rt, rn, offset))

    def str(self, rt: Reg, rn: Reg, offset: int = 0) -> None:
        size = 3 if rt.bits == 64 else 2
        if offset < 0 or (offset & ((1 << size) - 1)) != 0:
            self.emit(enc_ldr_str_simm(size, 0b00, 0b00, rt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(size, 0b00, rt, rn, offset))

    def ldrb(self, wt: Reg, rn: Reg, offset: int = 0) -> None:
        if wt.bits != 32:
            raise ValueError(f"ldrb requires 32-bit dest, got {wt}")
        if offset < 0:
            self.emit(enc_ldr_str_simm(0, 0b01, 0b00, wt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(0, 0b01, wt, rn, offset))

    def strb(self, wt: Reg, rn: Reg, offset: int = 0) -> None:
        if wt.bits != 32:
            raise ValueError(f"strb requires 32-bit src, got {wt}")
        if offset < 0:
            self.emit(enc_ldr_str_simm(0, 0b00, 0b00, wt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(0, 0b00, wt, rn, offset))

    def ldrh(self, wt: Reg, rn: Reg, offset: int = 0) -> None:
        if wt.bits != 32:
            raise ValueError(f"ldrh requires 32-bit dest, got {wt}")
        if offset < 0 or (offset & 1):
            self.emit(enc_ldr_str_simm(1, 0b01, 0b00, wt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(1, 0b01, wt, rn, offset))

    def strh(self, wt: Reg, rn: Reg, offset: int = 0) -> None:
        if wt.bits != 32:
            raise ValueError(f"strh requires 32-bit src, got {wt}")
        if offset < 0 or (offset & 1):
            self.emit(enc_ldr_str_simm(1, 0b00, 0b00, wt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(1, 0b00, wt, rn, offset))

    def ldrsw(self, xt: Reg, rn: Reg, offset: int = 0) -> None:
        if xt.bits != 64:
            raise ValueError(f"ldrsw requires 64-bit dest, got {xt}")
        if offset < 0 or (offset & 3):
            self.emit(enc_ldr_str_simm(2, 0b10, 0b00, xt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(2, 0b10, xt, rn, offset))

    def ldrsb(self, rt: Reg, rn: Reg, offset: int = 0) -> None:
        opc = 0b10 if rt.bits == 64 else 0b11
        if offset < 0:
            self.emit(enc_ldr_str_simm(0, opc, 0b00, rt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(0, opc, rt, rn, offset))

    def ldrsh(self, rt: Reg, rn: Reg, offset: int = 0) -> None:
        opc = 0b10 if rt.bits == 64 else 0b11
        if offset < 0 or (offset & 1):
            self.emit(enc_ldr_str_simm(1, opc, 0b00, rt, rn, offset))
        else:
            self.emit(enc_ldr_str_uimm(1, opc, rt, rn, offset))

    # Post-index & pre-index loads/stores
    def ldr_post(self, rt: Reg, rn: Reg, simm9: int) -> None:
        size = 3 if rt.bits == 64 else 2
        self.emit(enc_ldr_str_simm(size, 0b01, 0b01, rt, rn, simm9))

    def str_post(self, rt: Reg, rn: Reg, simm9: int) -> None:
        size = 3 if rt.bits == 64 else 2
        self.emit(enc_ldr_str_simm(size, 0b00, 0b01, rt, rn, simm9))

    def ldr_pre(self, rt: Reg, rn: Reg, simm9: int) -> None:
        size = 3 if rt.bits == 64 else 2
        self.emit(enc_ldr_str_simm(size, 0b01, 0b11, rt, rn, simm9))

    def str_pre(self, rt: Reg, rn: Reg, simm9: int) -> None:
        size = 3 if rt.bits == 64 else 2
        self.emit(enc_ldr_str_simm(size, 0b00, 0b11, rt, rn, simm9))

    def ldrb_post(self, wt: Reg, rn: Reg, simm9: int) -> None:
        self.emit(enc_ldr_str_simm(0, 0b01, 0b01, wt, rn, simm9))

    def strb_post(self, wt: Reg, rn: Reg, simm9: int) -> None:
        self.emit(enc_ldr_str_simm(0, 0b00, 0b01, wt, rn, simm9))

    def ldrb_pre(self, wt: Reg, rn: Reg, simm9: int) -> None:
        self.emit(enc_ldr_str_simm(0, 0b01, 0b11, wt, rn, simm9))

    def strb_pre(self, wt: Reg, rn: Reg, simm9: int) -> None:
        self.emit(enc_ldr_str_simm(0, 0b00, 0b11, wt, rn, simm9))

    def ldrh_post(self, wt: Reg, rn: Reg, simm9: int) -> None:
        self.emit(enc_ldr_str_simm(1, 0b01, 0b01, wt, rn, simm9))

    def strh_post(self, wt: Reg, rn: Reg, simm9: int) -> None:
        self.emit(enc_ldr_str_simm(1, 0b00, 0b01, wt, rn, simm9))

    # Register-offset loads/stores
    def ldr_reg(self, rt: Reg, rn: Reg, rm: Reg, scaled: bool = False) -> None:
        size = 3 if rt.bits == 64 else 2
        ext = "uxtx" if rm.bits == 64 else "uxtw"
        self.emit(enc_ldr_str_reg(size, 0b01, rt, rn, rm, scaled=scaled, extend=ext))

    def str_reg(self, rt: Reg, rn: Reg, rm: Reg, scaled: bool = False) -> None:
        size = 3 if rt.bits == 64 else 2
        ext = "uxtx" if rm.bits == 64 else "uxtw"
        self.emit(enc_ldr_str_reg(size, 0b00, rt, rn, rm, scaled=scaled, extend=ext))

    def ldrb_reg(self, wt: Reg, rn: Reg, rm: Reg) -> None:
        ext = "uxtx" if rm.bits == 64 else "uxtw"
        self.emit(enc_ldr_str_reg(0, 0b01, wt, rn, rm, scaled=False, extend=ext))

    def strb_reg(self, wt: Reg, rn: Reg, rm: Reg) -> None:
        ext = "uxtx" if rm.bits == 64 else "uxtw"
        self.emit(enc_ldr_str_reg(0, 0b00, wt, rn, rm, scaled=False, extend=ext))

    def ldrh_reg(self, wt: Reg, rn: Reg, rm: Reg, scaled: bool = False) -> None:
        ext = "uxtx" if rm.bits == 64 else "uxtw"
        self.emit(enc_ldr_str_reg(1, 0b01, wt, rn, rm, scaled=scaled, extend=ext))

    def strh_reg(self, wt: Reg, rn: Reg, rm: Reg, scaled: bool = False) -> None:
        ext = "uxtx" if rm.bits == 64 else "uxtw"
        self.emit(enc_ldr_str_reg(1, 0b00, wt, rn, rm, scaled=scaled, extend=ext))

    # Pair loads/stores
    def ldp(self, rt: Reg, rt2: Reg, rn: Reg, offset: int = 0) -> None:
        self.emit(enc_ldp_stp(True, 0b010, rt, rt2, rn, offset))

    def stp(self, rt: Reg, rt2: Reg, rn: Reg, offset: int = 0) -> None:
        self.emit(enc_ldp_stp(False, 0b010, rt, rt2, rn, offset))

    def ldp_post(self, rt: Reg, rt2: Reg, rn: Reg, offset: int) -> None:
        self.emit(enc_ldp_stp(True, 0b001, rt, rt2, rn, offset))

    def stp_pre(self, rt: Reg, rt2: Reg, rn: Reg, offset: int) -> None:
        self.emit(enc_ldp_stp(False, 0b011, rt, rt2, rn, offset))

    # ------------------------------------------------------------------
    # Function Prologue / Epilogue Convenience Helpers (-msave-restore)
    # ------------------------------------------------------------------

    @staticmethod
    def _outline_pairs(saved: list[Reg] | tuple[Reg, ...]) -> int:
        """Return helper pair count (1..5) for AAPCS64 outlined save/restore, or 0 for inline."""
        if not saved:
            return 0
        if all(r.bits == 64 and not r.is_sp and 19 <= r.num <= 27 for r in saved):
            return (max(r.num for r in saved) - 19) // 2 + 1
        return 0

    def _emit_save_restore_helpers(self) -> None:
        """Emit compact shared AAPCS64 register save/restore stubs once at end of `.text`."""
        if not self._used_save_pairs or self._save_emitted:
            return
        self._save_emitted = True
        reg_pairs = [(X19, X20), (X21, X22), (X23, X24), (X25, X26), (X27, XZR)]
        for k in sorted(self._used_save_pairs):
            with self.func(f"__save_p{k}"):
                self.stp_pre(FP, X16, SP, -16)
                for i in range(k):
                    self.stp_pre(reg_pairs[i][0], reg_pairs[i][1], SP, -16)
                self.ret()
        max_k = max(self._used_save_pairs)
        with self.func("__rest_regs"):
            for k in range(max_k, 0, -1):
                if k in self._used_save_pairs:
                    self.label(f"__rest_p{k}")
                r1, r2 = reg_pairs[k - 1]
                if r2 is XZR:
                    self.ldr_post(r1, SP, 16)
                else:
                    self.ldp_post(r1, r2, SP, 16)
            self.ldp_post(FP, LR, SP, 16)
            self.ret()

    def prologue(self, saved: list[Reg] = (), stack_bytes: int = 0) -> int:
        """Emit standard AAPCS64 frame prologue saving FP/LR + callee-saved regs.

        Uses outlined save/restore helpers (`-msave-restore` via IP0/X16) for X19..X27,
        keeping local stack space at `[SP, #0 .. stack_bytes-1]`.
        """
        local_aligned = (stack_bytes + 15) & ~15
        k = self._outline_pairs(saved)
        if k:
            self._used_save_pairs.add(k)
            self.mov(X16, LR)
            self.bl(f"__save_p{k}")
            if local_aligned:
                self.sub_imm(SP, SP, local_aligned)
            return (k + 1) * 16 + local_aligned

        regs = list(saved)
        if len(regs) % 2 == 1:
            regs.append(XZR)
        pair_count = 1 + len(regs) // 2
        save_bytes = pair_count * 16
        total = save_bytes + local_aligned
        if total <= 504 and local_aligned == 0:
            self.stp_pre(FP, LR, SP, -total)
            off = 16
            for i in range(0, len(regs), 2):
                self.stp(regs[i], regs[i + 1], SP, off)
                off += 16
        elif total <= 512:
            self.sub_imm(SP, SP, total)
            self.stp(FP, LR, SP, local_aligned)
            off = local_aligned + 16
            for i in range(0, len(regs), 2):
                self.stp(regs[i], regs[i + 1], SP, off)
                off += 16
        else:
            self.sub_imm(SP, SP, save_bytes)
            self.stp(FP, LR, SP, 0)
            self.mov(FP, SP)
            off = 16
            for i in range(0, len(regs), 2):
                self.stp(regs[i], regs[i + 1], FP, off)
                off += 16
            if local_aligned:
                self.sub_imm(SP, SP, local_aligned)
        return total

    def epilogue(self, saved: list[Reg] = (), stack_bytes: int = 0) -> None:
        """Emit matching AAPCS64 epilogue and `ret`."""
        local_aligned = (stack_bytes + 15) & ~15
        k = self._outline_pairs(saved)
        if k:
            self._used_save_pairs.add(k)
            if local_aligned:
                self.add_imm(SP, SP, local_aligned)
            self.b(f"__rest_p{k}")
            return

        regs = list(saved)
        if len(regs) % 2 == 1:
            regs.append(XZR)
        pair_count = 1 + len(regs) // 2
        save_bytes = pair_count * 16
        total = save_bytes + local_aligned
        if total <= 504 and local_aligned == 0:
            off = 16
            for i in range(0, len(regs), 2):
                r1, r2 = regs[i], regs[i + 1]
                if r2 is XZR:
                    self.ldr(r1, SP, off)
                else:
                    self.ldp(r1, r2, SP, off)
                off += 16
            self.ldp_post(FP, LR, SP, total)
        elif total <= 512:
            off = local_aligned + 16
            for i in range(0, len(regs), 2):
                r1, r2 = regs[i], regs[i + 1]
                if r2 is XZR:
                    self.ldr(r1, SP, off)
                else:
                    self.ldp(r1, r2, SP, off)
                off += 16
            self.ldp(FP, LR, SP, local_aligned)
            self.add_imm(SP, SP, total)
        else:
            if local_aligned:
                self.add_imm(SP, SP, local_aligned)
            off = 16
            for i in range(0, len(regs), 2):
                r1, r2 = regs[i], regs[i + 1]
                if r2 is XZR:
                    self.ldr(r1, FP, off)
                else:
                    self.ldp(r1, r2, FP, off)
                off += 16
            self.ldp(FP, LR, FP, 0)
            self.add_imm(SP, SP, save_bytes)
        self.ret()

    # ------------------------------------------------------------------
    # Resolution & ELF64 Emission
    # ------------------------------------------------------------------

    def _outline_machine_code(self) -> None:
        """Principled LLVM-style AArch64 MachineOutliner (`-moutline`) with exact suffix tail-sharing.

        Outlines repeated LR/SP-safe instruction sequences across non-leaf functions into shared
        stubs at the end of `.text`. Strictly preserves AAPCS64 stack frames, LR, SP, and NZCV.
        """
        if len(self.words) < 2000:
            return
        import collections

        for _pass_iter in range(3):
            ws = self.words
            n_words = len(ws)
            fx_map = {fx.word_index: fx for fx in self.fixups}
            label_idxs = {off // 4 for off in self.text_labels.values()}

            # Only outline inside functions with an outlined prologue (`MOV X16, LR; BL __save_pK`)
            # and strictly BEFORE the first epilogue `B __rest_pK` (so local tail helpers stay untouched).
            in_safe = [False] * n_words
            for _fn, s, e in self.functions:
                si, ei = s // 4, e // 4
                if si + 2 < ei and ws[si] == 0xAA1E03F0 and (si + 1) in fx_map and fx_map[si + 1].target.startswith("__save_p"):
                    body_start = si + 2
                    if body_start < ei and (ws[body_start] & 0xFFC003FF) == 0xD10003FF:
                        body_start += 1
                    body_end = ei
                    for idx in range(body_start, ei):
                        fx = fx_map.get(idx)
                        if fx and fx.kind == "b" and fx.target.startswith("__rest_"):
                            body_end = idx + 1  # extend to LAST epilogue B __rest_pK (skips local helpers after it)
                    for idx in range(body_start, body_end):
                        in_safe[idx] = True

            def is_safe_insn(w: int) -> bool:
                rd = w & 31
                rn = (w >> 5) & 31
                rm = (w >> 16) & 31
                if rd == 30 or rn == 30:
                    return False
                if (w & 0x1F800000) == 0x12800000:  # MOVZ/MOVN/MOVK
                    return rd != 31
                if (w & 0x3F800000) == 0x11000000:  # ADD/SUB imm (S=0): Rn=SP ok, Rd=SP rejected
                    return rd != 31
                if (w & 0x3F800000) == 0x31000000:  # ADDS/SUBS imm (CMP/CMN)
                    return True
                if (w & 0x1F000000) == 0x0A000000:  # Logical shifted reg
                    return rm != 30
                if (w & 0x1F800000) == 0x12000000:  # Logical imm
                    return ((w >> 29) & 3) == 3 or rd != 31
                if (w & 0x1F200000) == 0x0B000000:  # ADD/SUB/ADDS/SUBS shifted reg
                    return rm != 30
                if (w & 0x1F800000) == 0x13000000:  # Bitfield (LSL/LSR/ASR/UBFX/SBFX/BFI)
                    return True
                if (w & 0x3F000000) == 0x39000000:  # Unsigned-offset LDR/STR (incl [SP, #imm])
                    return True
                if (w & 0x3F200C00) == 0x38200800:  # Register-offset LDR/STR
                    return rm != 30
                if (w & 0x3B200400) == 0x38000400:  # Post/Pre-index LDR/STR (non-SP)
                    return rn != 31
                if (w & 0x3F800000) == 0x29000000:  # Signed-offset LDP/STP (non-writeback, non-LR)
                    return ((w >> 10) & 31) != 30
                if (w & 0x1FE00000) == 0x1A800000:  # CSEL/CSINC/CSINV/CSNEG/CSET
                    return rm != 30
                if (w & 0x5FE00000) == 0x1AC00000:  # 2-source (UDIV/SDIV/LSLV/LSRV/ASRV/RORV)
                    return rm != 30
                if (w & 0x7FE00000) == 0x1B000000:  # 3-source (MADD/MSUB/MUL)
                    return rm != 30 and ((w >> 10) & 31) != 30
                if (w & 0x5FE00000) == 0x5AC00000:  # 1-source (REV/REV16/RBIT/CLZ)
                    return True
                if self.target == "linux" and w == 0xD4000001:  # Linux SVC #0
                    return True
                return False

            tok: list[tuple | None] = [None] * n_words
            for i in range(n_words):
                fx = fx_map.get(i)
                if fx is not None:
                    if fx.kind == "adr" and fx.extra[0].num != 30:
                        tok[i] = ("ADR", fx.extra[0], fx.target)
                    elif fx.kind == "bl" and in_safe[i] and not fx.target.startswith("__save_"):
                        tok[i] = ("BL", fx.target)
                    elif fx.kind == "b" and not fx.target.startswith("."):
                        tok[i] = ("B_GLOB", fx.target)
                elif ws[i] == 0xD65F03C0:
                    tok[i] = ("RET", None)
                elif is_safe_insn(ws[i]):
                    tok[i] = ("W", ws[i])
                elif (ws[i] & 0xFFC003FF) == 0x910003FF:  # ADD SP, SP, #imm (only for B_GLOB tail-merge)
                    tok[i] = ("ADD_SP", ws[i])

            # replacements[start_idx] = (span_len, call_kind 'bl'|'b', stub_label)
            replacements: dict[int, tuple[int, str, str]] = {}
            used = [False] * n_words
            # Each stub is (stub_label, tuple_of_tokens, tail_kind 'ret'|'b_target', tail_target)
            stubs: list[tuple[str, tuple, str, str | None]] = []
            # Suffix map for zero-cost tail sharing: (tokens, tail_kind, tail_target) -> label
            suffix_map: dict[tuple, str] = {}
            stub_counter = getattr(self, "_out_id", 0)

            def register_stub(seq: tuple, tail_kind: str, tail_tgt: str | None) -> str:
                nonlocal stub_counter
                skey = (seq, tail_kind, tail_tgt)
                if skey in suffix_map:
                    return suffix_map[skey]
                stub_counter += 1
                lbl = f"__out_{stub_counter}"
                stubs.append((lbl, seq, tail_kind, tail_tgt))
                # Register ALL suffixes of this stub (offset j -> sub-label) for zero-byte tail sharing!
                suffix_map[skey] = lbl
                for j in range(1, len(seq)):
                    sub_key = (seq[j:], tail_kind, tail_tgt)
                    if sub_key not in suffix_map:
                        suffix_map[sub_key] = f"{lbl}_s{j}"
                return lbl

            # Pass 0: Tail-merge (k insns + B global_target OR RET) -> single B stub (zero LR clobber!)
            for k in range(6, 0, -1):
                occs: dict[tuple, list[int]] = collections.defaultdict(list)
                for i in range(n_words - k):
                    t_end = tok[i + k]
                    if t_end is None or t_end[0] not in ("B_GLOB", "RET") or used[i + k] or (i + k) in label_idxs:
                        continue
                    tkind = "b" if t_end[0] == "B_GLOB" else "ret"
                    ttgt = t_end[1] if t_end[0] == "B_GLOB" else None
                    allowed = ("W", "ADR", "ADD_SP") if t_end[0] == "B_GLOB" else ("W", "ADR")
                    if all(tok[i + j] and tok[i + j][0] in allowed and not used[i + j] and (j == 0 or (i + j) not in label_idxs) for j in range(k)):
                        occs[(tuple(tok[i : i + k]), tkind, ttgt)].append(i)
                for (seq, tkind, tgt), idxs in sorted(occs.items(), key=lambda kv: -(len(kv[1]) * k - (k + 1))):
                    nv = []
                    for idx in idxs:
                        if any(used[idx + j] for j in range(k + 1)):
                            continue
                        if not nv or idx >= nv[-1] + k + 1:
                            nv.append(idx)
                    skey = (seq, tkind, tgt)
                    stub_cost = 0 if skey in suffix_map else (k + 1)
                    if len(nv) * k > stub_cost:
                        lbl = register_stub(seq, tkind, tgt)
                        for idx in nv:
                            for j in range(k + 1):
                                used[idx + j] = True
                            replacements[idx] = (k + 1, "b", lbl)

            # Pass 1: Tail-call outlining (k pure/ADR insns + BL target) -> BL stub; stub = insns + B target
            for k in range(8, 0, -1):
                occs = collections.defaultdict(list)
                for i in range(n_words - k):
                    if not in_safe[i]:
                        continue
                    t_end = tok[i + k]
                    if t_end is None or t_end[0] != "BL" or used[i + k] or (i + k) in label_idxs:
                        continue
                    if all(in_safe[i + j] and tok[i + j] and tok[i + j][0] in ("W", "ADR") and not used[i + j] and (j == 0 or (i + j) not in label_idxs) for j in range(k)):
                        occs[(tuple(tok[i : i + k]), t_end[1])].append(i)
                for (seq, tgt), idxs in sorted(occs.items(), key=lambda kv: -(len(kv[1]) * k - (k + 1))):
                    nv = []
                    for idx in idxs:
                        if any(used[idx + j] for j in range(k + 1)):
                            continue
                        if not nv or idx >= nv[-1] + k + 1:
                            nv.append(idx)
                    skey = (seq, "b", tgt)
                    stub_cost = 0 if skey in suffix_map else (k + 1)
                    if len(nv) * k > stub_cost:
                        lbl = register_stub(seq, "b", tgt)
                        for idx in nv:
                            for j in range(k + 1):
                                used[idx + j] = True
                            replacements[idx] = (k + 1, "bl", lbl)

            # Pass 2: Pure/ADR sequence outlining (k insns -> BL stub; stub = insns + RET)
            for k in range(12, 1, -1):
                occs = collections.defaultdict(list)
                for i in range(n_words - k):
                    if not in_safe[i]:
                        continue
                    if all(in_safe[i + j] and tok[i + j] and tok[i + j][0] in ("W", "ADR") and not used[i + j] and (j == 0 or (i + j) not in label_idxs) for j in range(k)):
                        occs[tuple(tok[i : i + k])].append(i)
                for seq, idxs in sorted(occs.items(), key=lambda kv: -(len(kv[1]) * (k - 1) - (k + 1))):
                    nv = []
                    for idx in idxs:
                        if any(used[idx + j] for j in range(k)):
                            continue
                        if not nv or idx >= nv[-1] + k:
                            nv.append(idx)
                    skey = (seq, "ret", None)
                    stub_cost = 0 if skey in suffix_map else (k + 1)
                    if len(nv) * (k - 1) > stub_cost:
                        lbl = register_stub(seq, "ret", None)
                        for idx in nv:
                            for j in range(k):
                                used[idx + j] = True
                            replacements[idx] = (k, "bl", lbl)

            if not replacements:
                break
            self._out_id = stub_counter

            # Rebuild words, comments, fixups, text_labels, and functions cleanly via old_to_new map!
            new_words: list[int] = []
            new_fixups: list[Fixup] = []
            new_comments: dict[int, str] = {}
            old_to_new = [0] * (n_words + 1)
            i = 0
            while i < n_words:
                old_to_new[i] = len(new_words)
                if i in replacements:
                    span, ckind, lbl = replacements[i]
                    for j in range(1, span):
                        old_to_new[i + j] = len(new_words)
                    w_idx = len(new_words)
                    new_words.append(0)
                    new_fixups.append(Fixup(w_idx, ckind, lbl))
                    i += span
                else:
                    w_idx = len(new_words)
                    new_words.append(ws[i])
                    if i in self.comments:
                        new_comments[w_idx] = self.comments[i]
                    if i in fx_map:
                        fx = fx_map[i]
                        new_fixups.append(Fixup(w_idx, fx.kind, fx.target, fx.extra))
                    i += 1
            old_to_new[n_words] = len(new_words)

            self.words = new_words
            self.fixups = new_fixups
            self.comments = new_comments
            self.text_labels = {k: old_to_new[v // 4] * 4 for k, v in self.text_labels.items()}
            self.functions = [(fn, old_to_new[s // 4] * 4, old_to_new[e // 4] * 4) for fn, s, e in self.functions]

            # Append outlined stubs cleanly at the end of `.text` (with suffix sub-labels!)
            if stubs:
                stub_start = self.pc
                for lbl, seq, tail_kind, tail_tgt in stubs:
                    self.text_labels[lbl] = self.pc
                    for j, t in enumerate(seq):
                        if j > 0:
                            sub_lbl = f"{lbl}_s{j}"
                            if sub_lbl in suffix_map.values():
                                self.text_labels[sub_lbl] = self.pc
                        if t[0] in ("W", "ADD_SP"):
                            self.emit(t[1])
                        elif t[0] == "ADR":
                            w_idx = self.emit(0)
                            self.fixups.append(Fixup(w_idx, "adr", t[2], (t[1],)))
                    if tail_kind == "b":
                        self.b(tail_tgt)
                    else:
                        self.ret()
                self.functions.append((f"__outlined_p{_pass_iter}", stub_start, self.pc))

    def build(self, entry: str = "_start", include_sections: bool = True, include_symbols: bool = True) -> tuple[bytes, dict]:
        """Resolve all PC-relative fixups directly into raw 32-bit machine words and emit ELF64."""
        self._emit_save_restore_helpers()
        self._outline_machine_code()
        text_size = len(self.words) * 4
        text_vaddr = BASE_VADDR + TEXT_OFFSET
        rodata_pad = ((TEXT_OFFSET + text_size + 15) & ~15) - (TEXT_OFFSET + text_size)
        rodata_vaddr = BASE_VADDR + TEXT_OFFSET + text_size + rodata_pad

        def target_vaddr(label: str) -> int:
            if label in self.text_labels:
                return text_vaddr + self.text_labels[label]
            if label in self.rodata_labels:
                return rodata_vaddr + self.rodata_labels[label]
            raise KeyError(f"Undefined label: {label!r}")

        resolved = list(self.words)
        for fx in self.fixups:
            pc_vaddr = text_vaddr + fx.word_index * 4
            t_vaddr = target_vaddr(fx.target)
            delta = t_vaddr - pc_vaddr
            if fx.kind == "b":
                resolved[fx.word_index] = enc_b(delta)
            elif fx.kind == "bl":
                resolved[fx.word_index] = enc_bl(delta)
            elif fx.kind == "b_cond":
                resolved[fx.word_index] = enc_b_cond(fx.extra[0], delta)
            elif fx.kind == "cbz":
                resolved[fx.word_index] = enc_cbz(fx.extra[0], delta, nz=False)
            elif fx.kind == "cbnz":
                resolved[fx.word_index] = enc_cbz(fx.extra[0], delta, nz=True)
            elif fx.kind == "tbz":
                resolved[fx.word_index] = enc_tbz(fx.extra[0], fx.extra[1], delta, nz=False)
            elif fx.kind == "tbnz":
                resolved[fx.word_index] = enc_tbz(fx.extra[0], fx.extra[1], delta, nz=True)
            elif fx.kind == "adr":
                resolved[fx.word_index] = enc_adr(fx.extra[0], delta)
            elif fx.kind == "ldr_lit":
                resolved[fx.word_index] = enc_ldr_lit(fx.extra[0], delta)
            else:
                raise ValueError(f"Unknown fixup kind {fx.kind}")

        text_bytes = struct.pack(f"<{len(resolved)}I", *resolved) if resolved else b""
        if entry not in self.text_labels:
            raise KeyError(f"Entry point label {entry!r} not defined")
        entry_off = self.text_labels[entry]

        symbols = None
        if include_sections and include_symbols:
            core_syms = {"_start", "browser_main"}
            symbols = []
            for name, start, end in self.functions:
                # Export core subsystem symbols in ELF .symtab (all funcs still in browser.manifest.txt)
                if name in core_syms or len(self.functions) <= 24:
                    symbols.append((name, text_vaddr + start, end - start, 1, True))

        elf, info = build_elf64(
            text_bytes=text_bytes,
            rodata_bytes=bytes(self.rodata_buf),
            entry_offset=entry_off,
            symbols=symbols,
            include_sections=include_sections,
        )
        info["instruction_count"] = len(resolved)
        info["function_count"] = len(self.functions)
        info["resolved_words"] = resolved
        return elf, info

    def build_macho64(self, entry: str, dylibs: list[str]) -> tuple[bytes, dict]:
        """Resolve all fixups (including Mach-O __DATA __got ADRP) and emit native Apple Silicon Mach-O."""
        self._emit_save_restore_helpers()
        self._outline_machine_code()
        text_size = len(self.words) * 4
        text_vaddr = MACHO_BASE + MACHO_TEXT_OFF
        rodata_off = ((MACHO_TEXT_OFF + text_size + 15) & ~15)
        rodata_vaddr = MACHO_BASE + rodata_off
        data_vaddr = MACHO_BASE + ((rodata_off + len(self.rodata_buf) + MACHO_PAGE - 1) & ~(MACHO_PAGE - 1))

        def target_vaddr(label: str) -> int:
            if label == "__GOT__":
                return data_vaddr
            if label in self.text_labels:
                return text_vaddr + self.text_labels[label]
            if label in self.rodata_labels:
                return rodata_vaddr + self.rodata_labels[label]
            raise KeyError(f"Undefined label: {label!r}")

        resolved = list(self.words)
        for fx in self.fixups:
            pc_vaddr = text_vaddr + fx.word_index * 4
            t_vaddr = target_vaddr(fx.target)
            delta = t_vaddr - pc_vaddr
            if fx.kind == "b": resolved[fx.word_index] = enc_b(delta)
            elif fx.kind == "bl": resolved[fx.word_index] = enc_bl(delta)
            elif fx.kind == "b_cond": resolved[fx.word_index] = enc_b_cond(fx.extra[0], delta)
            elif fx.kind == "cbz": resolved[fx.word_index] = enc_cbz(fx.extra[0], delta, nz=False)
            elif fx.kind == "cbnz": resolved[fx.word_index] = enc_cbz(fx.extra[0], delta, nz=True)
            elif fx.kind == "tbz": resolved[fx.word_index] = enc_tbz(fx.extra[0], fx.extra[1], delta, nz=False)
            elif fx.kind == "tbnz": resolved[fx.word_index] = enc_tbz(fx.extra[0], fx.extra[1], delta, nz=True)
            elif fx.kind == "adr": resolved[fx.word_index] = enc_adr(fx.extra[0], delta)
            elif fx.kind == "ldr_lit": resolved[fx.word_index] = enc_ldr_lit(fx.extra[0], delta)
            elif fx.kind == "adrp_got":
                page_delta = (t_vaddr >> 12) - (pc_vaddr >> 12)
                resolved[fx.word_index] = enc_adrp(fx.extra[0], page_delta)
            else: raise ValueError(f"Unknown fixup kind {fx.kind}")

        text_bytes = struct.pack(f"<{len(resolved)}I", *resolved)
        macho, info = build_macho64(text_bytes, bytes(self.rodata_buf), self.text_labels[entry], dylibs, self.imports)
        info["instruction_count"] = len(resolved)
        info["function_count"] = len(self.functions)
        info["resolved_words"] = resolved
        return macho, info

    def format_hex_manifest(self, info: dict) -> str:
        """Generate an auditable hex/word manifest of every emitted AArch64 instruction."""
        lines = [
            "# Pure AArch64 Machine-Code Instruction Manifest",
            f"# Entry: 0x{info['entry_vaddr']:08x}  .text: 0x{info['text_vaddr']:08x} ({info['text_size']} bytes, {info['instruction_count']} instructions)",
            f"# .rodata: 0x{info['rodata_vaddr']:08x} ({info['rodata_size']} bytes)  Total ELF: {info['total_size']} bytes",
            "",
        ]
        addr_to_labels: dict[int, list[str]] = {}
        base = info["text_vaddr"]
        for lbl, off in self.text_labels.items():
            addr_to_labels.setdefault(base + off, []).append(lbl)
        for idx, word in enumerate(info["resolved_words"]):
            vaddr = base + idx * 4
            for lbl in addr_to_labels.get(vaddr, ()):
                lines.append(f"{vaddr:08x} <{lbl}>:")
            note = f"  ; {self.comments[idx]}" if idx in self.comments else ""
            lines.append(f"  {vaddr:08x}:  {word:08x}{note}")
        return "\n".join(lines) + "\n"
