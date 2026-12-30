// std/core/write_arm64_places.ph: Safe ARM64 lowering helpers for structs, arrays,
// slices (ptr, len), stack slots, checked bounds traps, and region alloc/free.
// Rule 1, Step 8a (writer-memory Part 1).
// Zero unsafe, zero extern "C", zero raw pointers, VERIFIED (0 unproven).

use std::core::write_arm64::{
  a64_emit_u32,
  a64_emit_imm64,
  a64_add_imm,
  a64_add_reg,
  a64_mul,
  a64_cmp_reg,
  a64_b_cond,
  a64_ldr_x_uoff,
  a64_str_x_uoff,
  a64_ldr_w_uoff,
  a64_str_w_uoff,
  a64_ldrh_uoff,
  a64_strh_uoff,
  a64_ldrb_uoff,
  a64_strb_uoff,
  a64_sxtb,
  a64_sxth,
  a64_sxtw,
  A64_CC,
  A64_SP
};

// Element byte width for scalar type names.
pub fn place_elem_size(is_u8: bool, is_u16: bool, is_u32: bool) -> u32 {
  if is_u8 { return 1u32 }
  if is_u16 { return 2u32 }
  if is_u32 { return 4u32 }
  8u32
}

pub fn place_align_up(v: u32, a: u32) -> u32 {
  if a <= 1u32 { return v }
  let rem: u32 = v % a
  if rem == 0u32 { v } else { v + (a - rem) }
}

// Appends a field `(name_off, name_len, field_size)` to struct `s_idx`, updating
// `struct_size[s_idx]` with natural alignment (capped at 8).
// Returns field offset (>= 0), or -1 on capacity overflow.
pub fn place_struct_add_field(
  s_idx: usize,
  name_off: usize,
  name_len: usize,
  f_size: u32,
  struct_size: &mut [u32],
  f_struct: &mut [i32],
  f_name_off: &mut [usize],
  f_name_len: &mut [usize],
  f_off: &mut [u32],
  f_sz: &mut [u32],
  n_fields: &mut [usize]
) -> i64 {
  if s_idx >= struct_size.len() || n_fields.len() < 1usize {
    eprintln("write_arm64_places: struct index out of range")
    return -1i64
  }
  let fi: usize = n_fields[0usize]
  if fi >= f_struct.len() || fi >= f_name_off.len() || fi >= f_name_len.len() || fi >= f_off.len() || fi >= f_sz.len() {
    eprintln("write_arm64_places: field table full")
    return -1i64
  }
  let align: u32 = if f_size >= 8u32 { 8u32 } else if f_size >= 4u32 { 4u32 } else if f_size >= 2u32 { 2u32 } else { 1u32 }
  let off: u32 = place_align_up(struct_size[s_idx], align)
  f_struct[fi] = s_idx as i32
  f_name_off[fi] = name_off
  f_name_len[fi] = name_len
  f_off[fi] = off
  f_sz[fi] = f_size
  struct_size[s_idx] = off + f_size
  n_fields[0usize] = fi + 1usize
  off as i64
}

// Emits `add x_rd, sp, #slot_off` (handles offsets >= 4096 via scratch x16).
// Note: ARM64 `add (shifted register)` treats reg 31 as XZR, not SP, so offsets >= 4096
// MUST use `add (extended register)` `ADD xd, sp, x16, UXTX #0` (`0x8B3063E0 | rd`).
pub fn a64_emit_sp_addr(buf: &mut [u8], pos_in: usize, rd: u32, slot_off: u32) -> usize {
  if slot_off < 4096u32 {
    return a64_emit_u32(buf, pos_in, a64_add_imm(true, rd, A64_SP, slot_off, false))
  }
  let pos: usize = a64_emit_imm64(buf, pos_in, 16u32, slot_off as u64)
  a64_emit_u32(buf, pos, 0x8B3063E0u32 | (rd & 31u32))
}

// Loads a scalar of width `elem_sz` (1, 2, 4, or 8 bytes) from `[base_reg + byte_off]` into `rd`.
pub fn a64_emit_load_typed(buf: &mut [u8], pos_in: usize, rd: u32, base_reg: u32, byte_off: u32, elem_sz: u32, is_signed: bool) -> usize {
  let mut pos: usize = pos_in
  let mut breg: u32 = base_reg
  let mut off: u32 = byte_off
  if off >= 4096u32 {
    pos = a64_emit_imm64(buf, pos, 16u32, off as u64)
    pos = a64_emit_u32(buf, pos, a64_add_reg(true, 16u32, base_reg, 16u32))
    breg = 16u32
    off = 0u32
  }
  if elem_sz == 1u32 {
    pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(rd, breg, off))
    if is_signed { pos = a64_emit_u32(buf, pos, a64_sxtb(true, rd, rd)) }
    return pos
  }
  if elem_sz == 2u32 {
    if (off & 1u32) != 0u32 {
      pos = a64_emit_imm64(buf, pos, 16u32, off as u64)
      pos = a64_emit_u32(buf, pos, a64_add_reg(true, 16u32, breg, 16u32))
      breg = 16u32
      off = 0u32
    }
    pos = a64_emit_u32(buf, pos, a64_ldrh_uoff(rd, breg, off))
    if is_signed { pos = a64_emit_u32(buf, pos, a64_sxth(true, rd, rd)) }
    return pos
  }
  if elem_sz == 4u32 {
    if (off & 3u32) != 0u32 {
      pos = a64_emit_imm64(buf, pos, 16u32, off as u64)
      pos = a64_emit_u32(buf, pos, a64_add_reg(true, 16u32, breg, 16u32))
      breg = 16u32
      off = 0u32
    }
    pos = a64_emit_u32(buf, pos, a64_ldr_w_uoff(rd, breg, off))
    if is_signed { pos = a64_emit_u32(buf, pos, a64_sxtw(rd, rd)) }
    return pos
  }
  if (off & 7u32) != 0u32 {
    pos = a64_emit_imm64(buf, pos, 16u32, off as u64)
    pos = a64_emit_u32(buf, pos, a64_add_reg(true, 16u32, breg, 16u32))
    breg = 16u32
    off = 0u32
  }
  a64_emit_u32(buf, pos, a64_ldr_x_uoff(rd, breg, off))
}

// Stores a scalar of width `elem_sz` (1, 2, 4, or 8 bytes) from `rt` into `[base_reg + byte_off]`.
pub fn a64_emit_store_typed(buf: &mut [u8], pos_in: usize, rt: u32, base_reg: u32, byte_off: u32, elem_sz: u32) -> usize {
  let mut pos: usize = pos_in
  let mut breg: u32 = base_reg
  let mut off: u32 = byte_off
  if off >= 4096u32 || (elem_sz > 1u32 && (off & (elem_sz - 1u32)) != 0u32) {
    pos = a64_emit_imm64(buf, pos, 16u32, off as u64)
    pos = a64_emit_u32(buf, pos, a64_add_reg(true, 16u32, base_reg, 16u32))
    breg = 16u32
    off = 0u32
  }
  if elem_sz == 1u32 { return a64_emit_u32(buf, pos, a64_strb_uoff(rt, breg, off)) }
  if elem_sz == 2u32 { return a64_emit_u32(buf, pos, a64_strh_uoff(rt, breg, off)) }
  if elem_sz == 4u32 { return a64_emit_u32(buf, pos, a64_str_w_uoff(rt, breg, off)) }
  a64_emit_u32(buf, pos, a64_str_x_uoff(rt, breg, off))
}

// Emits unsigned bounds check: if `idx_reg >= len_reg`, execute `trap_insn` (e.g. BRK #1 = 0xD4200020).
// Returns instruction byte position right after the trap.
pub fn a64_emit_bounds_check_trap(buf: &mut [u8], pos_in: usize, idx_reg: u32, len_reg: u32) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_cmp_reg(true, idx_reg, len_reg))
  // Skip 4-byte trap instruction when idx < len (unsigned A64_CC / LO): offset +8 bytes
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CC, 8i32))
  a64_emit_u32(buf, pos, 0xD4200020u32) // BRK #1 (clean SIGTRAP, rc=133)
}

// Computes element address `rd = ptr_reg + idx_reg * elem_sz` (clobbers x16 when elem_sz > 1).
pub fn a64_emit_elem_addr(buf: &mut [u8], pos_in: usize, rd: u32, ptr_reg: u32, idx_reg: u32, elem_sz: u32) -> usize {
  if elem_sz <= 1u32 {
    return a64_emit_u32(buf, pos_in, a64_add_reg(true, rd, ptr_reg, idx_reg))
  }
  let mut pos: usize = a64_emit_imm64(buf, pos_in, 16u32, elem_sz as u64)
  pos = a64_emit_u32(buf, pos, a64_mul(true, 16u32, idx_reg, 16u32))
  a64_emit_u32(buf, pos, a64_add_reg(true, rd, ptr_reg, 16u32))
}
