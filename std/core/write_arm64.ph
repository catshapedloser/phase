// std/core/write_arm64.ph: Phase's own ARM64 instruction writer (Step 8a, writer-core)
//
// Pure safe Phase: 0 unsafe, 0 extern "C", 0 unproven contracts.
// Encodes ARMv8-A / ARM64 little-endian 32-bit instructions in one pass:
//   - Numbers & full 64-bit immediates (movz, movn, movk, mov reg)
//   - Arithmetic & logic (add, sub, adds, subs, mul, msub, udiv, sdiv, and, orr, eor, lsl, lsr, asr, neg)
//   - Comparisons & conditional select (cmp, cmn, csel, csinc, cset for all cond codes)
//   - Casts / extensions (sxtb, sxth, sxtw, uxtb, uxth, uxtw)
//   - Stack frame slots & memory (stp/ldp pre/post/signed, str/ldr unsigned scaled, stur/ldur signed, large-offset scratch)
//   - Blocks, branches, labels, forward/backward fixups, calls & returns (b, bl, br, blr, ret, b.cond, cbz, cbnz, nop)
//   - AAPCS64 >8-argument call staging helper (x0..x7 + stack slots [sp, #(i-8)*8])
//   - Simple one-pass value-to-slot + register-cache allocator

// Condition codes (ARMv8-A Table C1-1)
pub const A64_EQ: u32 = 0u32;
pub const A64_NE: u32 = 1u32;
pub const A64_CS: u32 = 2u32; // HS (unsigned >=)
pub const A64_CC: u32 = 3u32; // LO (unsigned <)
pub const A64_MI: u32 = 4u32;
pub const A64_PL: u32 = 5u32;
pub const A64_VS: u32 = 6u32;
pub const A64_VC: u32 = 7u32;
pub const A64_HI: u32 = 8u32; // unsigned >
pub const A64_LS: u32 = 9u32; // unsigned <=
pub const A64_GE: u32 = 10u32; // signed >=
pub const A64_LT: u32 = 11u32; // signed <
pub const A64_GT: u32 = 12u32; // signed >
pub const A64_LE: u32 = 13u32; // signed <=
pub const A64_AL: u32 = 14u32;

// Standard registers
pub const A64_FP: u32 = 29u32;
pub const A64_LR: u32 = 30u32;
pub const A64_ZR: u32 = 31u32;
pub const A64_SP: u32 = 31u32;
pub const A64_SCRATCH0: u32 = 16u32; // IP0
pub const A64_SCRATCH1: u32 = 17u32; // IP1

// Fixup kinds for branch patching
pub const A64_FIX_B26: u32 = 1u32;
pub const A64_FIX_BL26: u32 = 2u32;
pub const A64_FIX_BCOND19: u32 = 3u32;
pub const A64_FIX_CBZ19: u32 = 4u32;
pub const A64_FIX_CBNZ19: u32 = 5u32;

// Pure 32-bit little-endian emitter into caller-provided buffer.
// Returns new byte cursor (or original pos if out of space).
pub fn a64_emit_u32(buf: &mut [u8], pos: usize, insn: u32) -> usize {
  if pos + 4usize > buf.len() {
    return pos
  }
  buf[pos] = (insn & 0xFFu32) as u8
  buf[pos + 1usize] = ((insn >> 8u32) & 0xFFu32) as u8
  buf[pos + 2usize] = ((insn >> 16u32) & 0xFFu32) as u8
  buf[pos + 3usize] = ((insn >> 24u32) & 0xFFu32) as u8
  pos + 4usize
}

pub fn a64_patch_u32(buf: &mut [u8], off: usize, insn: u32) -> bool {
  if off + 4usize > buf.len() {
    return false
  }
  buf[off] = (insn & 0xFFu32) as u8
  buf[off + 1usize] = ((insn >> 8u32) & 0xFFu32) as u8
  buf[off + 2usize] = ((insn >> 16u32) & 0xFFu32) as u8
  buf[off + 3usize] = ((insn >> 24u32) & 0xFFu32) as u8
  true
}

pub fn a64_read_u32(buf: &[u8], off: usize) -> u32 {
  if off + 4usize > buf.len() {
    return 0u32
  }
  (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32) | ((buf[off + 2usize] as u32) << 16u32) | ((buf[off + 3usize] as u32) << 24u32)
}

fn sf_bit(is64: bool) -> u32 {
  if is64 { 1u32 } else { 0u32 }
}

// ============================================================================
// 1. Immediates & Moves (movz, movn, movk, mov reg, full 64-bit constants)
// ============================================================================

pub fn a64_movz(is64: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x52800000u32 | ((hw & 3u32) << 21u32) | ((imm16 & 0xFFFFu32) << 5u32) | (rd & 31u32)
}

pub fn a64_movn(is64: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x12800000u32 | ((hw & 3u32) << 21u32) | ((imm16 & 0xFFFFu32) << 5u32) | (rd & 31u32)
}

pub fn a64_movk(is64: bool, rd: u32, imm16: u32, hw: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x72800000u32 | ((hw & 3u32) << 21u32) | ((imm16 & 0xFFFFu32) << 5u32) | (rd & 31u32)
}

pub fn a64_mov_reg(is64: bool, rd: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x2A0003E0u32 | ((rm & 31u32) << 16u32) | (rd & 31u32)
}

// Emits the fewest movz/movn/movk instructions for any 64-bit constant (1..4 insns).
pub fn a64_emit_imm64(buf: &mut [u8], pos_in: usize, rd: u32, val: u64) -> usize {
  let mut pos = pos_in
  let h0 = (val & 0xFFFFu64) as u32
  let h1 = ((val >> 16u64) & 0xFFFFu64) as u32
  let h2 = ((val >> 32u64) & 0xFFFFu64) as u32
  let h3 = ((val >> 48u64) & 0xFFFFu64) as u32
  let inv = val ^ 0xFFFFFFFFFFFFFFFFu64
  let n0 = (inv & 0xFFFFu64) as u32
  let n1 = ((inv >> 16u64) & 0xFFFFu64) as u32
  let n2 = ((inv >> 32u64) & 0xFFFFu64) as u32
  let n3 = ((inv >> 48u64) & 0xFFFFu64) as u32

  let mut z_cnt = 0u32
  if h0 != 0u32 { z_cnt = z_cnt + 1u32 }
  if h1 != 0u32 { z_cnt = z_cnt + 1u32 }
  if h2 != 0u32 { z_cnt = z_cnt + 1u32 }
  if h3 != 0u32 { z_cnt = z_cnt + 1u32 }

  let mut n_cnt = 0u32
  if n0 != 0u32 { n_cnt = n_cnt + 1u32 }
  if n1 != 0u32 { n_cnt = n_cnt + 1u32 }
  if n2 != 0u32 { n_cnt = n_cnt + 1u32 }
  if n3 != 0u32 { n_cnt = n_cnt + 1u32 }

  if z_cnt == 0u32 {
    return a64_emit_u32(buf, pos, a64_movz(true, rd, 0u32, 0u32))
  }
  if n_cnt == 0u32 {
    return a64_emit_u32(buf, pos, a64_movn(true, rd, 0u32, 0u32))
  }

  if z_cnt <= n_cnt {
    let mut first = true
    if h0 != 0u32 {
      pos = a64_emit_u32(buf, pos, a64_movz(true, rd, h0, 0u32))
      first = false
    }
    if h1 != 0u32 {
      let ins = if first { a64_movz(true, rd, h1, 1u32) } else { a64_movk(true, rd, h1, 1u32) }
      pos = a64_emit_u32(buf, pos, ins)
      first = false
    }
    if h2 != 0u32 {
      let ins = if first { a64_movz(true, rd, h2, 2u32) } else { a64_movk(true, rd, h2, 2u32) }
      pos = a64_emit_u32(buf, pos, ins)
      first = false
    }
    if h3 != 0u32 {
      let ins = if first { a64_movz(true, rd, h3, 3u32) } else { a64_movk(true, rd, h3, 3u32) }
      pos = a64_emit_u32(buf, pos, ins)
    }
  } else {
    let mut first = true
    if n0 != 0u32 {
      pos = a64_emit_u32(buf, pos, a64_movn(true, rd, n0, 0u32))
      first = false
    }
    if n1 != 0u32 {
      let ins = if first { a64_movn(true, rd, n1, 1u32) } else { a64_movk(true, rd, h1, 1u32) }
      pos = a64_emit_u32(buf, pos, ins)
      first = false
    }
    if n2 != 0u32 {
      let ins = if first { a64_movn(true, rd, n2, 2u32) } else { a64_movk(true, rd, h2, 2u32) }
      pos = a64_emit_u32(buf, pos, ins)
      first = false
    }
    if n3 != 0u32 {
      let ins = if first { a64_movn(true, rd, n3, 3u32) } else { a64_movk(true, rd, h3, 3u32) }
      pos = a64_emit_u32(buf, pos, ins)
    }
  }
  pos
}

// ============================================================================
// 2. Arithmetic & Logic (add, sub, adds, subs, mul, msub, udiv, sdiv, bitwise, shifts)
// ============================================================================

pub fn a64_add_imm(is64: bool, rd: u32, rn: u32, imm12: u32, shift12: bool) -> u32 {
  let sh = if shift12 { 1u32 << 22u32 } else { 0u32 }
  (sf_bit(is64) << 31u32) | 0x11000000u32 | sh | ((imm12 & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_sub_imm(is64: bool, rd: u32, rn: u32, imm12: u32, shift12: bool) -> u32 {
  let sh = if shift12 { 1u32 << 22u32 } else { 0u32 }
  (sf_bit(is64) << 31u32) | 0x51000000u32 | sh | ((imm12 & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_adds_imm(is64: bool, rd: u32, rn: u32, imm12: u32, shift12: bool) -> u32 {
  let sh = if shift12 { 1u32 << 22u32 } else { 0u32 }
  (sf_bit(is64) << 31u32) | 0x31000000u32 | sh | ((imm12 & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_subs_imm(is64: bool, rd: u32, rn: u32, imm12: u32, shift12: bool) -> u32 {
  let sh = if shift12 { 1u32 << 22u32 } else { 0u32 }
  (sf_bit(is64) << 31u32) | 0x71000000u32 | sh | ((imm12 & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_add_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x0B000000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_sub_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x4B000000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

// SUB (extended register), option=UXTX (0b011), imm3=0.
// Unlike SUB (shifted register), register 31 in rd/rn encodes SP, not XZR.
pub fn a64_sub_sp_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x4B206000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_adds_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x2B000000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_subs_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x6B000000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_neg_reg(is64: bool, rd: u32, rm: u32) -> u32 {
  a64_sub_reg(is64, rd, A64_ZR, rm)
}

pub fn a64_mul(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1B007C00u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_madd(is64: bool, rd: u32, rn: u32, rm: u32, ra: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1B000000u32 | ((rm & 31u32) << 16u32) | ((ra & 31u32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_msub(is64: bool, rd: u32, rn: u32, rm: u32, ra: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1B008000u32 | ((rm & 31u32) << 16u32) | ((ra & 31u32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_udiv(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1AC00800u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_sdiv(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1AC00C00u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_and_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x0A000000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_orr_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x2A000000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_eor_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x4A000000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_lsl_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1AC02000u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_lsr_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1AC02400u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_asr_reg(is64: bool, rd: u32, rn: u32, rm: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1AC02800u32 | ((rm & 31u32) << 16u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

// ============================================================================
// 3. Comparisons & Conditional Select (cmp, cmn, csel, csinc, cset)
// ============================================================================

pub fn a64_cmp_reg(is64: bool, rn: u32, rm: u32) -> u32 {
  a64_subs_reg(is64, A64_ZR, rn, rm)
}

pub fn a64_cmp_imm(is64: bool, rn: u32, imm12: u32) -> u32 {
  a64_subs_imm(is64, A64_ZR, rn, imm12, false)
}

pub fn a64_cmn_imm(is64: bool, rn: u32, imm12: u32) -> u32 {
  a64_adds_imm(is64, A64_ZR, rn, imm12, false)
}

pub fn a64_csel(is64: bool, rd: u32, rn: u32, rm: u32, cond: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1A800000u32 | ((rm & 31u32) << 16u32) | ((cond & 15u32) << 12u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_csinc(is64: bool, rd: u32, rn: u32, rm: u32, cond: u32) -> u32 {
  (sf_bit(is64) << 31u32) | 0x1A800400u32 | ((rm & 31u32) << 16u32) | ((cond & 15u32) << 12u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_cset(is64: bool, rd: u32, cond: u32) -> u32 {
  a64_csinc(is64, rd, A64_ZR, A64_ZR, cond ^ 1u32)
}

// ============================================================================
// 4. Casts / Bitfield Sign & Zero Extensions (sxtb, sxth, sxtw, uxtb, uxth, uxtw)
// ============================================================================

pub fn a64_sbfm(is64: bool, rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
  let n = sf_bit(is64)
  (n << 31u32) | 0x13000000u32 | (n << 22u32) | ((immr & 63u32) << 16u32) | ((imms & 63u32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_ubfm(is64: bool, rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
  let n = sf_bit(is64)
  (n << 31u32) | 0x53000000u32 | (n << 22u32) | ((immr & 63u32) << 16u32) | ((imms & 63u32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_sxtb(is64: bool, rd: u32, rn: u32) -> u32 { a64_sbfm(is64, rd, rn, 0u32, 7u32) }
pub fn a64_sxth(is64: bool, rd: u32, rn: u32) -> u32 { a64_sbfm(is64, rd, rn, 0u32, 15u32) }
pub fn a64_sxtw(rd: u32, rn: u32) -> u32 { a64_sbfm(true, rd, rn, 0u32, 31u32) }
pub fn a64_uxtb(rd: u32, rn: u32) -> u32 { a64_ubfm(false, rd, rn, 0u32, 7u32) }
pub fn a64_uxth(rd: u32, rn: u32) -> u32 { a64_ubfm(false, rd, rn, 0u32, 15u32) }
// Zero-extend 32-bit W to 64-bit X (implicit in 32-bit MOV Wd, Wn)
pub fn a64_uxtw(rd: u32, rn: u32) -> u32 { a64_mov_reg(false, rd, rn) }

// ============================================================================
// 5. Memory & Stack Frame Slots (str/ldr, stur/ldur, stp/ldp)
// ============================================================================

pub fn a64_str_x_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0xF9000000u32 | (((byte_off >> 3u32) & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_ldr_x_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0xF9400000u32 | (((byte_off >> 3u32) & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_str_w_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0xB9000000u32 | (((byte_off >> 2u32) & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_ldr_w_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0xB9400000u32 | (((byte_off >> 2u32) & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_strh_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0x79000000u32 | (((byte_off >> 1u32) & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_ldrh_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0x79400000u32 | (((byte_off >> 1u32) & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_strb_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0x39000000u32 | ((byte_off & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_ldrb_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0x39400000u32 | ((byte_off & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_stur_x(rt: u32, rn: u32, simm9: i32) -> u32 {
  0xF8000000u32 | (((simm9 as u32) & 0x1FFu32) << 12u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_ldur_x(rt: u32, rn: u32, simm9: i32) -> u32 {
  0xF8400000u32 | (((simm9 as u32) & 0x1FFu32) << 12u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_stur_w(rt: u32, rn: u32, simm9: i32) -> u32 {
  0xB8000000u32 | (((simm9 as u32) & 0x1FFu32) << 12u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_ldur_w(rt: u32, rn: u32, simm9: i32) -> u32 {
  0xB8400000u32 | (((simm9 as u32) & 0x1FFu32) << 12u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

pub fn a64_stp_pre(rt1: u32, rt2: u32, rn: u32, simm_bytes: i32) -> u32 {
  let imm7 = ((simm_bytes / 8i32) as u32) & 0x7Fu32
  0xA9800000u32 | (imm7 << 15u32) | ((rt2 & 31u32) << 10u32) | ((rn & 31u32) << 5u32) | (rt1 & 31u32)
}

pub fn a64_ldp_post(rt1: u32, rt2: u32, rn: u32, simm_bytes: i32) -> u32 {
  let imm7 = ((simm_bytes / 8i32) as u32) & 0x7Fu32
  0xA8C00000u32 | (imm7 << 15u32) | ((rt2 & 31u32) << 10u32) | ((rn & 31u32) << 5u32) | (rt1 & 31u32)
}

pub fn a64_stp_off(rt1: u32, rt2: u32, rn: u32, simm_bytes: i32) -> u32 {
  let imm7 = ((simm_bytes / 8i32) as u32) & 0x7Fu32
  0xA9000000u32 | (imm7 << 15u32) | ((rt2 & 31u32) << 10u32) | ((rn & 31u32) << 5u32) | (rt1 & 31u32)
}

pub fn a64_ldp_off(rt1: u32, rt2: u32, rn: u32, simm_bytes: i32) -> u32 {
  let imm7 = ((simm_bytes / 8i32) as u32) & 0x7Fu32
  0xA9400000u32 | (imm7 << 15u32) | ((rt2 & 31u32) << 10u32) | ((rn & 31u32) << 5u32) | (rt1 & 31u32)
}

// Emits store to [x29, -slot_off] handling both small (stur) and large (>256B) frame offsets.
pub fn a64_emit_store_slot(buf: &mut [u8], pos_in: usize, rt: u32, slot_off: u32) -> usize {
  let mut pos = pos_in
  if slot_off <= 256u32 {
    return a64_emit_u32(buf, pos, a64_stur_x(rt, A64_FP, 0i32 - (slot_off as i32)))
  }
  pos = a64_emit_imm64(buf, pos, A64_SCRATCH0, slot_off as u64)
  pos = a64_emit_u32(buf, pos, a64_sub_reg(true, A64_SCRATCH0, A64_FP, A64_SCRATCH0))
  a64_emit_u32(buf, pos, a64_str_x_uoff(rt, A64_SCRATCH0, 0u32))
}

// Emits load from [x29, -slot_off] handling both small (ldur) and large (>256B) frame offsets.
pub fn a64_emit_load_slot(buf: &mut [u8], pos_in: usize, rt: u32, slot_off: u32) -> usize {
  let mut pos = pos_in
  if slot_off <= 256u32 {
    return a64_emit_u32(buf, pos, a64_ldur_x(rt, A64_FP, 0i32 - (slot_off as i32)))
  }
  pos = a64_emit_imm64(buf, pos, A64_SCRATCH0, slot_off as u64)
  pos = a64_emit_u32(buf, pos, a64_sub_reg(true, A64_SCRATCH0, A64_FP, A64_SCRATCH0))
  a64_emit_u32(buf, pos, a64_ldr_x_uoff(rt, A64_SCRATCH0, 0u32))
}

// 1-instruction SP-relative store for fixed-SP frames (sp == x29 - frame_bytes).
// Cuts 3-instruction (>256B FP) slot accesses to 1 instruction for offsets up to 32760 B.
pub fn a64_emit_store_slot_frame(buf: &mut [u8], pos_in: usize, rt: u32, slot_off: u32, frame_bytes: u32) -> usize {
  if slot_off <= 256u32 {
    return a64_emit_u32(buf, pos_in, a64_stur_x(rt, A64_FP, 0i32 - (slot_off as i32)))
  }
  if frame_bytes >= slot_off {
    let sp_off: u32 = frame_bytes - slot_off
    if sp_off <= 32760u32 && (sp_off & 7u32) == 0u32 {
      return a64_emit_u32(buf, pos_in, a64_str_x_uoff(rt, A64_SP, sp_off))
    }
  }
  a64_emit_store_slot(buf, pos_in, rt, slot_off)
}

// 1-instruction SP-relative load for fixed-SP frames (sp == x29 - frame_bytes).
pub fn a64_emit_load_slot_frame(buf: &mut [u8], pos_in: usize, rt: u32, slot_off: u32, frame_bytes: u32) -> usize {
  if slot_off <= 256u32 {
    return a64_emit_u32(buf, pos_in, a64_ldur_x(rt, A64_FP, 0i32 - (slot_off as i32)))
  }
  if frame_bytes >= slot_off {
    let sp_off: u32 = frame_bytes - slot_off
    if sp_off <= 32760u32 && (sp_off & 7u32) == 0u32 {
      return a64_emit_u32(buf, pos_in, a64_ldr_x_uoff(rt, A64_SP, sp_off))
    }
  }
  a64_emit_load_slot(buf, pos_in, rt, slot_off)
}

pub fn a64_rbit(rd: u32, rn: u32) -> u32 {
  0xDAC00000u32 | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

pub fn a64_clz(rd: u32, rn: u32) -> u32 {
  0xDAC01000u32 | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

// Standard 16-byte-aligned AAPCS64 prologue / epilogue.
pub fn a64_emit_prologue(buf: &mut [u8], pos_in: usize, frame_bytes_in: u32) -> usize {
  let frame_bytes = (frame_bytes_in + 15u32) & 0xFFFFFFF0u32
  let mut pos = a64_emit_u32(buf, pos_in, a64_stp_pre(A64_FP, A64_LR, A64_SP, -16i32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, A64_FP, A64_SP, 0u32, false))
  if frame_bytes > 0u32 {
    if frame_bytes <= 4095u32 {
      pos = a64_emit_u32(buf, pos, a64_sub_imm(true, A64_SP, A64_SP, frame_bytes, false))
    } else {
      pos = a64_emit_imm64(buf, pos, A64_SCRATCH0, frame_bytes as u64)
      pos = a64_emit_u32(buf, pos, a64_sub_sp_reg(true, A64_SP, A64_SP, A64_SCRATCH0))
    }
  }
  pos
}

pub fn a64_emit_epilogue(buf: &mut [u8], pos_in: usize, frame_bytes_in: u32) -> usize {
  let frame_bytes = (frame_bytes_in + 15u32) & 0xFFFFFFF0u32
  let mut pos = pos_in
  if frame_bytes > 0u32 {
    pos = a64_emit_u32(buf, pos, a64_add_imm(true, A64_SP, A64_FP, 0u32, false))
  }
  pos = a64_emit_u32(buf, pos, a64_ldp_post(A64_FP, A64_LR, A64_SP, 16i32))
  a64_emit_u32(buf, pos, a64_ret(A64_LR))
}

// ============================================================================
// 6. Branches, Calls, Returns & Far-Branch Label Patching
// ============================================================================

pub fn a64_nop() -> u32 { 0xD503201Fu32 }

pub fn a64_b(byte_off: i32) -> u32 {
  let imm26 = ((byte_off >> 2i32) as u32) & 0x03FFFFFFu32
  0x14000000u32 | imm26
}

pub fn a64_bl(byte_off: i32) -> u32 {
  let imm26 = ((byte_off >> 2i32) as u32) & 0x03FFFFFFu32
  0x94000000u32 | imm26
}

pub fn a64_b_cond(cond: u32, byte_off: i32) -> u32 {
  let imm19 = ((byte_off >> 2i32) as u32) & 0x7FFFFu32
  0x54000000u32 | (imm19 << 5u32) | (cond & 15u32)
}

pub fn a64_cbz(is64: bool, rt: u32, byte_off: i32) -> u32 {
  let imm19 = ((byte_off >> 2i32) as u32) & 0x7FFFFu32
  (sf_bit(is64) << 31u32) | 0x34000000u32 | (imm19 << 5u32) | (rt & 31u32)
}

pub fn a64_cbnz(is64: bool, rt: u32, byte_off: i32) -> u32 {
  let imm19 = ((byte_off >> 2i32) as u32) & 0x7FFFFu32
  (sf_bit(is64) << 31u32) | 0x35000000u32 | (imm19 << 5u32) | (rt & 31u32)
}

pub fn a64_br(rn: u32) -> u32 { 0xD61F0000u32 | ((rn & 31u32) << 5u32) }
pub fn a64_blr(rn: u32) -> u32 { 0xD63F0000u32 | ((rn & 31u32) << 5u32) }
pub fn a64_ret(rn: u32) -> u32 { 0xD65F0000u32 | ((rn & 31u32) << 5u32) }

// Patch a recorded branch fixup at `fix_off` to target `target_off`.
// Returns true if offset fits in the instruction's immediate range.
pub fn a64_patch_branch(buf: &mut [u8], fix_off: usize, target_off: usize, kind: u32, aux: u32, is64: bool) -> bool {
  let diff: i64 = (target_off as i64) - (fix_off as i64)
  if (diff & 3i64) != 0i64 {
    return false
  }
  if kind == A64_FIX_B26 {
    if diff < -134217728i64 || diff > 134217724i64 { return false }
    return a64_patch_u32(buf, fix_off, a64_b(diff as i32))
  }
  if kind == A64_FIX_BL26 {
    if diff < -134217728i64 || diff > 134217724i64 { return false }
    return a64_patch_u32(buf, fix_off, a64_bl(diff as i32))
  }
  if diff < -1048576i64 || diff > 1048572i64 {
    return false
  }
  if kind == A64_FIX_BCOND19 {
    return a64_patch_u32(buf, fix_off, a64_b_cond(aux, diff as i32))
  }
  if kind == A64_FIX_CBZ19 {
    return a64_patch_u32(buf, fix_off, a64_cbz(is64, aux, diff as i32))
  }
  if kind == A64_FIX_CBNZ19 {
    return a64_patch_u32(buf, fix_off, a64_cbnz(is64, aux, diff as i32))
  }
  false
}

// ============================================================================
// 7. AAPCS64 >8-Argument Call Staging & One-Pass Value-Slot Mapper
// ============================================================================

// Loads argument `arg_idx` into `dst_reg` following AAPCS64:
//   - args 0..7 come from registers x0..x7
//   - args 8..N come from caller stack [x29, #(16 + (arg_idx - 8) * 8)]
pub fn a64_emit_load_arg(buf: &mut [u8], pos_in: usize, arg_idx: u32, dst_reg: u32) -> usize {
  if arg_idx < 8u32 {
    if dst_reg == arg_idx {
      return pos_in
    }
    return a64_emit_u32(buf, pos_in, a64_mov_reg(true, dst_reg, arg_idx))
  }
  let stack_off = 16u32 + (arg_idx - 8u32) * 8u32
  if stack_off <= 32760u32 {
    return a64_emit_u32(buf, pos_in, a64_ldr_x_uoff(dst_reg, A64_FP, stack_off))
  }
  let mut pos = a64_emit_imm64(buf, pos_in, A64_SCRATCH0, stack_off as u64)
  pos = a64_emit_u32(buf, pos, a64_add_reg(true, A64_SCRATCH0, A64_FP, A64_SCRATCH0))
  a64_emit_u32(buf, pos, a64_ldr_x_uoff(dst_reg, A64_SCRATCH0, 0u32))
}

// Returns the byte offset below x29 for value slot `val_id` (8-byte slots starting at -8).
pub fn a64_slot_offset(val_id: u32) -> u32 {
  (val_id + 1u32) * 8u32
}

// Total 16-byte-aligned frame size needed for `n_slots` 64-bit value slots.
pub fn a64_frame_size_for_slots(n_slots: u32) -> u32 {
  let raw = n_slots * 8u32
  (raw + 15u32) & 0xFFFFFFF0u32
}

// Returns register for outgoing arg `arg_idx` (x0..x7), or A64_ZR if spilled to stack.
pub fn a64_arg_reg(arg_idx: u32) -> u32 {
  if arg_idx < 8u32 { arg_idx } else { A64_ZR }
}

// Stores outgoing argument `arg_idx` from `src_reg`:
//   - args 0..7 moved into x0..x7
//   - args 8..N stored into [sp, #(arg_idx - 8) * 8]
pub fn a64_emit_store_out_arg(buf: &mut [u8], pos_in: usize, arg_idx: u32, src_reg: u32) -> usize {
  if arg_idx < 8u32 {
    if src_reg == arg_idx {
      return pos_in
    }
    return a64_emit_u32(buf, pos_in, a64_mov_reg(true, arg_idx, src_reg))
  }
  let sp_off = (arg_idx - 8u32) * 8u32
  if sp_off <= 32760u32 {
    return a64_emit_u32(buf, pos_in, a64_str_x_uoff(src_reg, A64_SP, sp_off))
  }
  let mut pos = a64_emit_imm64(buf, pos_in, A64_SCRATCH0, sp_off as u64)
  pos = a64_emit_u32(buf, pos, a64_add_reg(true, A64_SCRATCH0, A64_SP, A64_SCRATCH0))
  a64_emit_u32(buf, pos, a64_str_x_uoff(src_reg, A64_SCRATCH0, 0u32))
}
