"""Bit-accurate AArch64 (ARMv8-A) 32-bit machine-code instruction encoder.

Every function directly computes a 32-bit little-endian ARMv8-A instruction word
from the ARM Architecture Reference Manual (ARM DDI 0487) bit-field definitions.
Zero external assembler (`as`/`gas`/`llvm-mc`) is used anywhere.
"""

from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True)
class Reg:
    num: int
    bits: int       # 32 or 64
    is_sp: bool = False

    def __repr__(self) -> str:
        if self.num == 31:
            if self.is_sp:
                return "sp" if self.bits == 64 else "wsp"
            return "xzr" if self.bits == 64 else "wzr"
        return f"{'x' if self.bits == 64 else 'w'}{self.num}"

    @property
    def w(self) -> "Reg":
        return Reg(self.num, 32, self.is_sp)

    @property
    def x(self) -> "Reg":
        return Reg(self.num, 64, self.is_sp)


# 64-bit general purpose registers X0..X30, XZR, SP
X = [Reg(i, 64) for i in range(31)]
W = [Reg(i, 32) for i in range(31)]

(
    X0, X1, X2, X3, X4, X5, X6, X7,
    X8, X9, X10, X11, X12, X13, X14, X15,
    X16, X17, X18, X19, X20, X21, X22, X23,
    X24, X25, X26, X27, X28, X29, X30,
) = X
(
    W0, W1, W2, W3, W4, W5, W6, W7,
    W8, W9, W10, W11, W12, W13, W14, W15,
    W16, W17, W18, W19, W20, W21, W22, W23,
    W24, W25, W26, W27, W28, W29, W30,
) = W

XZR = Reg(31, 64, is_sp=False)
WZR = Reg(31, 32, is_sp=False)
SP = Reg(31, 64, is_sp=True)
WSP = Reg(31, 32, is_sp=True)
FP = X29
LR = X30
STATE = X28  # Pinned global browser state struct pointer

# Condition codes (ARM ARM C1.2.4)
COND = {
    "eq": 0b0000, "ne": 0b0001,
    "cs": 0b0010, "hs": 0b0010,
    "cc": 0b0011, "lo": 0b0011,
    "mi": 0b0100, "pl": 0b0101,
    "vs": 0b0110, "vc": 0b0111,
    "hi": 0b1000, "ls": 0b1001,
    "ge": 0b1010, "lt": 0b1011,
    "gt": 0b1100, "le": 0b1101,
    "al": 0b1110, "nv": 0b1111,
}

SHIFT_TYPES = {"lsl": 0, "lsr": 1, "asr": 2, "ror": 3}

EXTEND_TYPES = {
    "uxtb": 0b000, "uxth": 0b001, "uxtw": 0b010, "uxtx": 0b011,
    "sxtb": 0b100, "sxth": 0b101, "sxtw": 0b110, "sxtx": 0b111,
}


def _check_reg(r: Reg, bits: int | None = None, allow_sp: bool = False, allow_zr: bool = True) -> int:
    if not isinstance(r, Reg):
        raise TypeError(f"Expected Reg, got {r!r}")
    if bits is not None and r.bits != bits:
        raise ValueError(f"Expected {bits}-bit reg, got {r!r}")
    if r.num == 31:
        if r.is_sp and not allow_sp:
            raise ValueError(f"SP/WSP not permitted in this operand slot: {r!r}")
        if (not r.is_sp) and not allow_zr:
            raise ValueError(f"XZR/WZR not permitted in this operand slot: {r!r}")
    return r.num


def _sf(r: Reg) -> int:
    return 1 if r.bits == 64 else 0


def _mask_signed(val: int, bits: int, name: str = "imm") -> int:
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    if not (lo <= val <= hi):
        raise ValueError(f"{name}={val} out of signed {bits}-bit range [{lo}, {hi}]")
    return val & ((1 << bits) - 1)


def _mask_unsigned(val: int, bits: int, name: str = "imm") -> int:
    hi = (1 << bits) - 1
    if not (0 <= val <= hi):
        raise ValueError(f"{name}={val} out of unsigned {bits}-bit range [0, {hi}]")
    return val


def encode_bitmask_imm(val: int, bits: int = 64) -> tuple[int, int, int]:
    """Encode an ARMv8 logical immediate as (N, immr, imms).

    Follows ARM ARM DecodeBitMasks inverse: value must be a non-zero, non-all-ones
    repeating pattern of size e in {2, 4, 8, 16, 32, 64} where each element is a
    rotated contiguous run of 1s.
    """
    mask = (1 << bits) - 1
    val &= mask
    if val == 0 or val == mask:
        raise ValueError(f"Bitmask immediate cannot be 0 or all-ones: {hex(val)}")

    # Find smallest repeating element size e
    size = bits
    while size > 2:
        half = size // 2
        half_mask = (1 << half) - 1
        if (val & half_mask) == ((val >> half) & half_mask):
            size = half
            val &= half_mask
        else:
            break

    elem_mask = (1 << size) - 1
    # Rotate right until LSB=1 and MSB=0 (so run of 1s starts at bit 0)
    # Find rotation r in [0, size-1] such that ror(val, r) has form (1<<ones)-1
    for rot in range(size):
        # Test if rotating right by (size - rot) % size (i.e. val rotated right by rot)
        # Actually ARM DecodeBitMasks rotates (1<<ones)-1 RIGHT by immr to get val!
        # So rotating val LEFT by immr gives (1<<ones)-1.
        rotated = ((val << rot) | (val >> (size - rot))) & elem_mask if rot else val
        # Check if rotated is contiguous 1s at LSB: (rotated & (rotated + 1)) == 0
        if rotated != 0 and (rotated & (rotated + 1)) == 0:
            ones = rotated.bit_length()
            if ones == size:
                raise ValueError("Invalid all-ones element")
            n = 1 if size == 64 else 0
            # imms encodes size and (ones - 1): (~(size * 2 - 1) & 0x3f) | (ones - 1)
            if size == 64:
                imms = ones - 1
            else:
                imms = ((~(size * 2 - 1)) & 0x3F) | (ones - 1)
            immr = rot % size
            return (n, immr, imms)

    raise ValueError(f"Value {hex(val)} is not a valid {bits}-bit ARMv8 logical immediate")


# ==============================================================================
# Data Processing — Immediate
# ==============================================================================

def enc_add_sub_imm(op: int, s: int, rd: Reg, rn: Reg, imm12: int, shift12: bool = False) -> int:
    sf = _sf(rd)
    if rd.bits != rn.bits:
        raise ValueError(f"Register width mismatch: {rd}, {rn}")
    d = _check_reg(rd, allow_sp=(s == 0), allow_zr=(s == 1))
    n = _check_reg(rn, allow_sp=True, allow_zr=False)
    imm = _mask_unsigned(imm12, 12, "imm12")
    sh = 1 if shift12 else 0
    return (sf << 31) | (op << 30) | (s << 29) | (0b100010 << 23) | (sh << 22) | (imm << 10) | (n << 5) | d


def enc_add_imm(rd: Reg, rn: Reg, imm12: int, shift12: bool = False) -> int:
    return enc_add_sub_imm(0, 0, rd, rn, imm12, shift12)


def enc_adds_imm(rd: Reg, rn: Reg, imm12: int, shift12: bool = False) -> int:
    return enc_add_sub_imm(0, 1, rd, rn, imm12, shift12)


def enc_sub_imm(rd: Reg, rn: Reg, imm12: int, shift12: bool = False) -> int:
    return enc_add_sub_imm(1, 0, rd, rn, imm12, shift12)


def enc_subs_imm(rd: Reg, rn: Reg, imm12: int, shift12: bool = False) -> int:
    return enc_add_sub_imm(1, 1, rd, rn, imm12, shift12)


def enc_mov_wide(opc: int, rd: Reg, imm16: int, shift: int = 0) -> int:
    sf = _sf(rd)
    d = _check_reg(rd, allow_sp=False, allow_zr=True)
    imm = _mask_unsigned(imm16, 16, "imm16")
    if shift not in (0, 16, 32, 48) or (sf == 0 and shift >= 32):
        raise ValueError(f"Invalid MOV wide shift {shift} for {rd}")
    hw = shift // 16
    return (sf << 31) | (opc << 29) | (0b100101 << 23) | (hw << 21) | (imm << 5) | d


def enc_movn(rd: Reg, imm16: int, shift: int = 0) -> int:
    return enc_mov_wide(0b00, rd, imm16, shift)


def enc_movz(rd: Reg, imm16: int, shift: int = 0) -> int:
    return enc_mov_wide(0b10, rd, imm16, shift)


def enc_movk(rd: Reg, imm16: int, shift: int = 0) -> int:
    return enc_mov_wide(0b11, rd, imm16, shift)


def enc_logical_imm(opc: int, rd: Reg, rn: Reg, imm: int) -> int:
    sf = _sf(rd)
    if rd.bits != rn.bits:
        raise ValueError(f"Register width mismatch: {rd}, {rn}")
    d = _check_reg(rd, allow_sp=(opc != 0b11), allow_zr=(opc == 0b11))
    n = _check_reg(rn, allow_sp=False, allow_zr=True)
    N, immr, imms = encode_bitmask_imm(imm, rd.bits)
    return (sf << 31) | (opc << 29) | (0b100100 << 23) | (N << 22) | (immr << 16) | (imms << 10) | (n << 5) | d


def enc_and_imm(rd: Reg, rn: Reg, imm: int) -> int:
    return enc_logical_imm(0b00, rd, rn, imm)


def enc_orr_imm(rd: Reg, rn: Reg, imm: int) -> int:
    return enc_logical_imm(0b01, rd, rn, imm)


def enc_eor_imm(rd: Reg, rn: Reg, imm: int) -> int:
    return enc_logical_imm(0b10, rd, rn, imm)


def enc_ands_imm(rd: Reg, rn: Reg, imm: int) -> int:
    return enc_logical_imm(0b11, rd, rn, imm)


def enc_bitfield(opc: int, rd: Reg, rn: Reg, immr: int, imms: int) -> int:
    sf = _sf(rd)
    if rd.bits != rn.bits:
        raise ValueError(f"Register width mismatch: {rd}, {rn}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    r = _mask_unsigned(immr, 6, "immr")
    s = _mask_unsigned(imms, 6, "imms")
    if sf == 0 and (r >= 32 or s >= 32):
        raise ValueError(f"32-bit bitfield shift out of range: immr={r}, imms={s}")
    return (sf << 31) | (opc << 29) | (0b100110 << 23) | (sf << 22) | (r << 16) | (s << 10) | (n << 5) | d


def enc_sbfm(rd: Reg, rn: Reg, immr: int, imms: int) -> int:
    return enc_bitfield(0b00, rd, rn, immr, imms)


def enc_bfm(rd: Reg, rn: Reg, immr: int, imms: int) -> int:
    return enc_bitfield(0b01, rd, rn, immr, imms)


def enc_ubfm(rd: Reg, rn: Reg, immr: int, imms: int) -> int:
    return enc_bitfield(0b10, rd, rn, immr, imms)


def enc_lsl_imm(rd: Reg, rn: Reg, shift: int) -> int:
    w = rd.bits
    if not (0 <= shift < w):
        raise ValueError(f"LSL shift {shift} out of range for {w}-bit")
    if shift == 0:
        return enc_orr_reg(rd, XZR if w == 64 else WZR, rn)
    return enc_ubfm(rd, rn, (-shift) % w, w - 1 - shift)


def enc_lsr_imm(rd: Reg, rn: Reg, shift: int) -> int:
    w = rd.bits
    if not (0 <= shift < w):
        raise ValueError(f"LSR shift {shift} out of range for {w}-bit")
    return enc_ubfm(rd, rn, shift, w - 1)


def enc_asr_imm(rd: Reg, rn: Reg, shift: int) -> int:
    w = rd.bits
    if not (0 <= shift < w):
        raise ValueError(f"ASR shift {shift} out of range for {w}-bit")
    return enc_sbfm(rd, rn, shift, w - 1)


def enc_ubfx(rd: Reg, rn: Reg, lsb: int, width: int) -> int:
    return enc_ubfm(rd, rn, lsb, lsb + width - 1)


def enc_sbfx(rd: Reg, rn: Reg, lsb: int, width: int) -> int:
    return enc_sbfm(rd, rn, lsb, lsb + width - 1)


def enc_bfi(rd: Reg, rn: Reg, lsb: int, width: int) -> int:
    w = rd.bits
    return enc_bfm(rd, rn, (-lsb) % w, width - 1)


def enc_extr(rd: Reg, rn: Reg, rm: Reg, lsb: int) -> int:
    sf = _sf(rd)
    if rd.bits != rn.bits or rd.bits != rm.bits:
        raise ValueError(f"Register width mismatch: {rd}, {rn}, {rm}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    if not (0 <= lsb < rd.bits):
        raise ValueError(f"EXTR lsb {lsb} out of range")
    return (sf << 31) | (0b00100111 << 23) | (sf << 22) | (m << 16) | (lsb << 10) | (n << 5) | d


def enc_ror_imm(rd: Reg, rn: Reg, shift: int) -> int:
    return enc_extr(rd, rn, rn, shift)


def enc_adr(rd: Reg, byte_offset: int) -> int:
    d = _check_reg(rd, bits=64, allow_sp=False)
    imm = _mask_signed(byte_offset, 21, "adr offset")
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return (0 << 31) | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | d


def enc_adrp(rd: Reg, page_offset: int) -> int:
    d = _check_reg(rd, bits=64, allow_sp=False)
    imm = _mask_signed(page_offset, 21, "adrp page offset")
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return (1 << 31) | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | d


# ==============================================================================
# Data Processing — Register
# ==============================================================================

def enc_add_sub_reg(op: int, s: int, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    sf = _sf(rd)
    if not (rd.bits == rn.bits == rm.bits):
        raise ValueError(f"Register width mismatch: {rd}, {rn}, {rm}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    if shift not in ("lsl", "lsr", "asr"):
        raise ValueError(f"Invalid shift {shift} for ADD/SUB reg")
    sh = SHIFT_TYPES[shift]
    if not (0 <= amount < rd.bits):
        raise ValueError(f"Shift amount {amount} out of range")
    return (sf << 31) | (op << 30) | (s << 29) | (0b01011 << 24) | (sh << 22) | (m << 16) | (amount << 10) | (n << 5) | d


def enc_add_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_add_sub_reg(0, 0, rd, rn, rm, shift, amount)


def enc_adds_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_add_sub_reg(0, 1, rd, rn, rm, shift, amount)


def enc_sub_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_add_sub_reg(1, 0, rd, rn, rm, shift, amount)


def enc_subs_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_add_sub_reg(1, 1, rd, rn, rm, shift, amount)


def enc_add_sub_ext(op: int, s: int, rd: Reg, rn: Reg, rm: Reg, extend: str = "uxtx", shift: int = 0) -> int:
    sf = _sf(rd)
    if rd.bits != rn.bits:
        raise ValueError(f"Width mismatch: {rd}, {rn}")
    d = _check_reg(rd, allow_sp=(s == 0), allow_zr=(s == 1))
    n = _check_reg(rn, allow_sp=True, allow_zr=False)
    m = _check_reg(rm, allow_sp=False)
    opt = EXTEND_TYPES[extend]
    sh = _mask_unsigned(shift, 3, "ext shift")
    if sh > 4:
        raise ValueError(f"Extended register shift {sh} > 4")
    return (sf << 31) | (op << 30) | (s << 29) | (0b01011001 << 21) | (m << 16) | (opt << 13) | (sh << 10) | (n << 5) | d


def enc_adc_sbc(op: int, s: int, rd: Reg, rn: Reg, rm: Reg) -> int:
    sf = _sf(rd)
    if not (rd.bits == rn.bits == rm.bits):
        raise ValueError(f"Width mismatch: {rd}, {rn}, {rm}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    return (sf << 31) | (op << 30) | (s << 29) | (0b11010000 << 21) | (m << 16) | (n << 5) | d


def enc_adc(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_adc_sbc(0, 0, rd, rn, rm)


def enc_adcs(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_adc_sbc(0, 1, rd, rn, rm)


def enc_sbc(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_adc_sbc(1, 0, rd, rn, rm)


def enc_sbcs(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_adc_sbc(1, 1, rd, rn, rm)


def enc_logical_reg(opc: int, invert: int, rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    sf = _sf(rd)
    if not (rd.bits == rn.bits == rm.bits):
        raise ValueError(f"Width mismatch: {rd}, {rn}, {rm}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    sh = SHIFT_TYPES[shift]
    if not (0 <= amount < rd.bits):
        raise ValueError(f"Shift amount {amount} out of range")
    return (sf << 31) | (opc << 29) | (0b01010 << 24) | (sh << 22) | (invert << 21) | (m << 16) | (amount << 10) | (n << 5) | d


def enc_and_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b00, 0, rd, rn, rm, shift, amount)


def enc_bic_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b00, 1, rd, rn, rm, shift, amount)


def enc_orr_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b01, 0, rd, rn, rm, shift, amount)


def enc_orn_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b01, 1, rd, rn, rm, shift, amount)


def enc_eor_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b10, 0, rd, rn, rm, shift, amount)


def enc_eon_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b10, 1, rd, rn, rm, shift, amount)


def enc_ands_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b11, 0, rd, rn, rm, shift, amount)


def enc_bics_reg(rd: Reg, rn: Reg, rm: Reg, shift: str = "lsl", amount: int = 0) -> int:
    return enc_logical_reg(0b11, 1, rd, rn, rm, shift, amount)


def enc_dp2(opcode: int, rd: Reg, rn: Reg, rm: Reg) -> int:
    sf = _sf(rd)
    if not (rd.bits == rn.bits == rm.bits):
        raise ValueError(f"Width mismatch: {rd}, {rn}, {rm}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    return (sf << 31) | (0b0011010110 << 21) | (m << 16) | (opcode << 10) | (n << 5) | d


def enc_udiv(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_dp2(0b000010, rd, rn, rm)


def enc_sdiv(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_dp2(0b000011, rd, rn, rm)


def enc_lslv(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_dp2(0b001000, rd, rn, rm)


def enc_lsrv(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_dp2(0b001001, rd, rn, rm)


def enc_asrv(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_dp2(0b001010, rd, rn, rm)


def enc_rorv(rd: Reg, rn: Reg, rm: Reg) -> int:
    return enc_dp2(0b001011, rd, rn, rm)


def enc_dp1(opcode: int, rd: Reg, rn: Reg) -> int:
    sf = _sf(rd)
    if rd.bits != rn.bits:
        raise ValueError(f"Width mismatch: {rd}, {rn}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    return (sf << 31) | (0b1011010110 << 21) | (opcode << 10) | (n << 5) | d


def enc_rbit(rd: Reg, rn: Reg) -> int:
    return enc_dp1(0b000000, rd, rn)


def enc_rev16(rd: Reg, rn: Reg) -> int:
    return enc_dp1(0b000001, rd, rn)


def enc_rev32(rd: Reg, rn: Reg) -> int:
    if rd.bits != 64:
        raise ValueError("REV32 is 64-bit; use REV for 32-bit registers")
    return enc_dp1(0b000010, rd, rn)


def enc_rev(rd: Reg, rn: Reg) -> int:
    return enc_dp1(0b000011 if rd.bits == 64 else 0b000010, rd, rn)


def enc_clz(rd: Reg, rn: Reg) -> int:
    return enc_dp1(0b000100, rd, rn)


def enc_madd(rd: Reg, rn: Reg, rm: Reg, ra: Reg) -> int:
    sf = _sf(rd)
    if not (rd.bits == rn.bits == rm.bits == ra.bits):
        raise ValueError(f"Width mismatch: {rd}, {rn}, {rm}, {ra}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    a = _check_reg(ra, allow_sp=False)
    return (sf << 31) | (0b0011011000 << 21) | (m << 16) | (0 << 15) | (a << 10) | (n << 5) | d


def enc_msub(rd: Reg, rn: Reg, rm: Reg, ra: Reg) -> int:
    sf = _sf(rd)
    if not (rd.bits == rn.bits == rm.bits == ra.bits):
        raise ValueError(f"Width mismatch: {rd}, {rn}, {rm}, {ra}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    a = _check_reg(ra, allow_sp=False)
    return (sf << 31) | (0b0011011000 << 21) | (m << 16) | (1 << 15) | (a << 10) | (n << 5) | d


def enc_mul(rd: Reg, rn: Reg, rm: Reg) -> int:
    zr = XZR if rd.bits == 64 else WZR
    return enc_madd(rd, rn, rm, zr)


def enc_umulh(rd: Reg, rn: Reg, rm: Reg) -> int:
    d = _check_reg(rd, bits=64, allow_sp=False)
    n = _check_reg(rn, bits=64, allow_sp=False)
    m = _check_reg(rm, bits=64, allow_sp=False)
    return (1 << 31) | (0b0011011110 << 21) | (m << 16) | (0b011111 << 10) | (n << 5) | d


def enc_smulh(rd: Reg, rn: Reg, rm: Reg) -> int:
    d = _check_reg(rd, bits=64, allow_sp=False)
    n = _check_reg(rn, bits=64, allow_sp=False)
    m = _check_reg(rm, bits=64, allow_sp=False)
    return (1 << 31) | (0b0011011010 << 21) | (m << 16) | (0b011111 << 10) | (n << 5) | d


def enc_umaddl(rd: Reg, wn: Reg, wm: Reg, xa: Reg) -> int:
    d = _check_reg(rd, bits=64, allow_sp=False)
    n = _check_reg(wn, bits=32, allow_sp=False)
    m = _check_reg(wm, bits=32, allow_sp=False)
    a = _check_reg(xa, bits=64, allow_sp=False)
    return (1 << 31) | (0b0011011101 << 21) | (m << 16) | (0 << 15) | (a << 10) | (n << 5) | d


def enc_csel_family(op: int, op2: int, rd: Reg, rn: Reg, rm: Reg, cond: str) -> int:
    sf = _sf(rd)
    if not (rd.bits == rn.bits == rm.bits):
        raise ValueError(f"Width mismatch: {rd}, {rn}, {rm}")
    d = _check_reg(rd, allow_sp=False)
    n = _check_reg(rn, allow_sp=False)
    m = _check_reg(rm, allow_sp=False)
    c = COND[cond.lower()]
    return (sf << 31) | (op << 30) | (0b011010100 << 21) | (m << 16) | (c << 12) | (op2 << 10) | (n << 5) | d


def enc_csel(rd: Reg, rn: Reg, rm: Reg, cond: str) -> int:
    return enc_csel_family(0, 0, rd, rn, rm, cond)


def enc_csinc(rd: Reg, rn: Reg, rm: Reg, cond: str) -> int:
    return enc_csel_family(0, 1, rd, rn, rm, cond)


def enc_csinv(rd: Reg, rn: Reg, rm: Reg, cond: str) -> int:
    return enc_csel_family(1, 0, rd, rn, rm, cond)


def enc_csneg(rd: Reg, rn: Reg, rm: Reg, cond: str) -> int:
    return enc_csel_family(1, 1, rd, rn, rm, cond)


def invert_cond(cond: str) -> str:
    c = COND[cond.lower()] ^ 1
    for k, v in COND.items():
        if v == c:
            return k
    raise ValueError(f"Cannot invert cond {cond}")


def enc_cset(rd: Reg, cond: str) -> int:
    zr = XZR if rd.bits == 64 else WZR
    return enc_csinc(rd, zr, zr, invert_cond(cond))


def enc_csetm(rd: Reg, cond: str) -> int:
    zr = XZR if rd.bits == 64 else WZR
    return enc_csinv(rd, zr, zr, invert_cond(cond))


# ==============================================================================
# Branches, Exceptions & System
# ==============================================================================

def enc_b(byte_offset: int) -> int:
    if byte_offset & 3:
        raise ValueError(f"Branch offset not 4-byte aligned: {byte_offset}")
    imm26 = _mask_signed(byte_offset >> 2, 26, "b offset")
    return (0b000101 << 26) | imm26


def enc_bl(byte_offset: int) -> int:
    if byte_offset & 3:
        raise ValueError(f"BL offset not 4-byte aligned: {byte_offset}")
    imm26 = _mask_signed(byte_offset >> 2, 26, "bl offset")
    return (0b100101 << 26) | imm26


def enc_b_cond(cond: str, byte_offset: int) -> int:
    if byte_offset & 3:
        raise ValueError(f"B.cond offset not 4-byte aligned: {byte_offset}")
    imm19 = _mask_signed(byte_offset >> 2, 19, "b.cond offset")
    c = COND[cond.lower()]
    return (0b01010100 << 24) | (imm19 << 5) | c


def enc_cbz(rt: Reg, byte_offset: int, nz: bool = False) -> int:
    if byte_offset & 3:
        raise ValueError(f"CBZ offset not 4-byte aligned: {byte_offset}")
    sf = _sf(rt)
    t = _check_reg(rt, allow_sp=False)
    imm19 = _mask_signed(byte_offset >> 2, 19, "cbz offset")
    op = 1 if nz else 0
    return (sf << 31) | (0b011010 << 25) | (op << 24) | (imm19 << 5) | t


def enc_tbz(rt: Reg, bit: int, byte_offset: int, nz: bool = False) -> int:
    if byte_offset & 3:
        raise ValueError(f"TBZ offset not 4-byte aligned: {byte_offset}")
    if not (0 <= bit < rt.bits):
        raise ValueError(f"TBZ bit {bit} out of range for {rt}")
    t = _check_reg(rt, allow_sp=False)
    imm14 = _mask_signed(byte_offset >> 2, 14, "tbz offset")
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    op = 1 if nz else 0
    return (b5 << 31) | (0b011011 << 25) | (op << 24) | (b40 << 19) | (imm14 << 5) | t


def enc_br(rn: Reg) -> int:
    n = _check_reg(rn, bits=64, allow_sp=False)
    return 0xD61F0000 | (n << 5)


def enc_blr(rn: Reg) -> int:
    n = _check_reg(rn, bits=64, allow_sp=False)
    return 0xD63F0000 | (n << 5)


def enc_scvtf_dx(dd: int, rn: Reg) -> int:
    """SCVTF Dd, Xn (signed int64 -> float64)"""
    n = _check_reg(rn, bits=64, allow_sp=False)
    return 0x9E620000 | (n << 5) | (dd & 31)


def enc_fcvtzs_xd(rd: Reg, dn: int) -> int:
    """FCVTZS Xd, Dn (float64 -> signed int64)"""
    d = _check_reg(rd, bits=64, allow_sp=False)
    return 0x9E780000 | ((dn & 31) << 5) | d


def enc_ret(rn: Reg = LR) -> int:
    n = _check_reg(rn, bits=64, allow_sp=False)
    return 0xD65F0000 | (n << 5)


def enc_svc(imm16: int = 0) -> int:
    imm = _mask_unsigned(imm16, 16, "svc imm16")
    return 0xD4000001 | (imm << 5)


def enc_brk(imm16: int = 0) -> int:
    imm = _mask_unsigned(imm16, 16, "brk imm16")
    return 0xD4200000 | (imm << 5)


def enc_nop() -> int:
    return 0xD503201F


# ==============================================================================
# Loads & Stores
# ==============================================================================

def enc_ldr_str_uimm(size: int, opc: int, rt: Reg, rn: Reg, offset: int = 0) -> int:
    """Unsigned scaled immediate offset load/store: [Rn, #offset]."""
    scale = 1 << size
    if offset < 0 or (offset & (scale - 1)) != 0:
        raise ValueError(f"Offset {offset} must be non-negative multiple of {scale}")
    imm12 = _mask_unsigned(offset >> size, 12, "scaled uimm12")
    t = _check_reg(rt, allow_sp=False)
    n = _check_reg(rn, bits=64, allow_sp=True, allow_zr=False)
    return (size << 30) | (0b111001 << 24) | (opc << 22) | (imm12 << 10) | (n << 5) | t


def enc_ldr_str_simm(size: int, opc: int, mode: int, rt: Reg, rn: Reg, simm9: int) -> int:
    """Unscaled signed 9-bit offset load/store: mode 0=unscaled, 1=post-index, 3=pre-index."""
    imm9 = _mask_signed(simm9, 9, "simm9")
    t = _check_reg(rt, allow_sp=False)
    n = _check_reg(rn, bits=64, allow_sp=True, allow_zr=False)
    return (size << 30) | (0b111000 << 24) | (opc << 22) | (0 << 21) | (imm9 << 12) | (mode << 10) | (n << 5) | t


def enc_ldr_str_reg(size: int, opc: int, rt: Reg, rn: Reg, rm: Reg, scaled: bool = False, extend: str = "uxtx") -> int:
    """Register-offset load/store: [Rn, Rm{, LSL #size}]."""
    t = _check_reg(rt, allow_sp=False)
    n = _check_reg(rn, bits=64, allow_sp=True, allow_zr=False)
    m = _check_reg(rm, allow_sp=False)
    opt = EXTEND_TYPES[extend]
    if extend in ("uxtw", "sxtw") and rm.bits != 32:
        raise ValueError(f"{extend} requires 32-bit index reg, got {rm}")
    if extend in ("uxtx", "sxtx") and rm.bits != 64:
        raise ValueError(f"{extend} requires 64-bit index reg, got {rm}")
    s = 1 if scaled else 0
    return (size << 30) | (0b111000 << 24) | (opc << 22) | (1 << 21) | (m << 16) | (opt << 13) | (s << 12) | (0b10 << 10) | (n << 5) | t


def enc_ldp_stp(is_load: bool, mode: int, rt: Reg, rt2: Reg, rn: Reg, offset: int = 0) -> int:
    """Pair load/store: mode 0b001=post, 0b010=offset, 0b011=pre."""
    if rt.bits != rt2.bits:
        raise ValueError(f"LDP/STP register width mismatch: {rt}, {rt2}")
    opc = 0b10 if rt.bits == 64 else 0b00
    scale = 8 if rt.bits == 64 else 4
    if offset % scale != 0:
        raise ValueError(f"LDP/STP offset {offset} must be multiple of {scale}")
    imm7 = _mask_signed(offset // scale, 7, "ldp/stp imm7")
    t = _check_reg(rt, allow_sp=False)
    t2 = _check_reg(rt2, allow_sp=False)
    n = _check_reg(rn, bits=64, allow_sp=True, allow_zr=False)
    L = 1 if is_load else 0
    return (opc << 30) | (0b1010 << 26) | (mode << 23) | (L << 22) | (imm7 << 15) | (t2 << 10) | (n << 5) | t


def enc_ldr_lit(rt: Reg, byte_offset: int) -> int:
    if byte_offset & 3:
        raise ValueError(f"LDR literal offset not 4-byte aligned: {byte_offset}")
    opc = 0b01 if rt.bits == 64 else 0b00
    t = _check_reg(rt, allow_sp=False)
    imm19 = _mask_signed(byte_offset >> 2, 19, "ldr literal offset")
    return (opc << 30) | (0b011000 << 24) | (imm19 << 5) | t
