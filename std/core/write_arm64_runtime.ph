// std/core/write_arm64_runtime.ph: Safe ARM64 runtime lowering helpers for
// checked region malloc/free (overflow + NULL guards + zeroed slots),
// memset/memcpy, bounds-checked subslice & assert, integer/bool/float formatting,
// bytes equality, fd writes, and stdin reading.
// Rule 1, Step 8a (writer-memory Part 2).
// Zero unsafe, zero extern "C", zero raw pointers, VERIFIED (0 unproven).

use std::core::write_arm64::{
  a64_emit_u32,
  a64_emit_imm64,
  a64_mov_reg,
  a64_add_imm,
  a64_add_reg,
  a64_sub_imm,
  a64_subs_imm,
  a64_sub_reg,
  a64_neg_reg,
  a64_mul,
  a64_udiv,
  a64_msub,
  a64_lsr_reg,
  a64_and_reg,
  a64_cmp_reg,
  a64_cmp_imm,
  a64_csel,
  a64_cset,
  a64_b,
  a64_bl,
  a64_b_cond,
  a64_cbz,
  a64_cbnz,
  a64_ldr_x_uoff,
  a64_ldrb_uoff,
  a64_strb_uoff,
  a64_strh_uoff,
  a64_str_w_uoff,
  a64_str_x_uoff,
  a64_emit_load_slot,
  a64_emit_store_slot,
  A64_EQ,
  A64_NE,
  A64_CC,
  A64_CS,
  A64_LS,
  A64_LT, A64_LE,
  A64_ZR
};

const A64_BRK_1: u32 = 0xD4200020u32;

// Raw IEEE-754 double scalar encodings (ARM64)
fn a64_fmov_d_from_x(dd: u32, xn: u32) -> u32 {
  0x9E670000u32 | ((xn & 31u32) << 5u32) | (dd & 31u32)
}

fn a64_fabs_d(dd: u32, dn: u32) -> u32 {
  0x1E60C000u32 | ((dn & 31u32) << 5u32) | (dd & 31u32)
}

fn a64_fcvtzs_x_from_d(xd: u32, dn: u32) -> u32 {
  0x9E780000u32 | ((dn & 31u32) << 5u32) | (xd & 31u32)
}

fn a64_ucvtf_d_from_x(dd: u32, xn: u32) -> u32 {
  0x9E630000u32 | ((xn & 31u32) << 5u32) | (dd & 31u32)
}

fn a64_fsub_d(dd: u32, dn: u32, dm: u32) -> u32 {
  0x1E603800u32 | ((dm & 31u32) << 16u32) | ((dn & 31u32) << 5u32) | (dd & 31u32)
}

fn a64_fmul_d(dd: u32, dn: u32, dm: u32) -> u32 {
  0x1E600800u32 | ((dm & 31u32) << 16u32) | ((dn & 31u32) << 5u32) | (dd & 31u32)
}

fn emit_bl_stub(buf: &mut [u8], pos: usize, stub_off: usize, user_code_off: usize) -> usize {
  let cur_abs: i64 = (user_code_off + pos) as i64
  let tgt_abs: i64 = stub_off as i64
  let delta: i32 = (tgt_abs - cur_abs) as i32
  a64_emit_u32(buf, pos, a64_bl(delta))
}

pub fn a64_rt_emit_trap(buf: &mut [u8], pos: usize) -> usize {
  a64_emit_u32(buf, pos, A64_BRK_1)
}

// Traps with `brk #1` if `cond_reg == 0`.
pub fn a64_rt_emit_assert_true(buf: &mut [u8], pos_in: usize, cond_reg: u32) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_cbnz(true, cond_reg, 8i32))
  a64_emit_u32(buf, pos, A64_BRK_1)
}

// Checked `count * elem_sz` -> `_malloc(max(bytes, 1))`, trapping on overflow or NULL.
// Clobbers x0, x1..x17; returns non-NULL pointer in x0.
pub fn a64_rt_emit_checked_malloc(
  buf: &mut [u8], pos_in: usize, cnt_reg: u32, elem_sz: u32,
  stub_malloc_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = pos_in
  let esz: u64 = if elem_sz == 0u32 { 1u64 } else { elem_sz as u64 }
  if esz == 1u64 {
    pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, cnt_reg))
  } else {
    let max_cnt: u64 = 0xFFFFFFFFFFFFFFFFu64 / esz
    pos = a64_emit_imm64(buf, pos, 16u32, max_cnt)
    pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, cnt_reg, 16u32))
    pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LS, 8i32))
    pos = a64_emit_u32(buf, pos, A64_BRK_1)
    pos = a64_emit_imm64(buf, pos, 16u32, esz)
    pos = a64_emit_u32(buf, pos, a64_mul(true, 0u32, cnt_reg, 16u32))
  }
  // Allocate at least 1 byte so malloc(0) returning NULL cannot false-trap.
  pos = a64_emit_imm64(buf, pos, 16u32, 1u64)
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 0u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_csel(true, 0u32, 16u32, 0u32, A64_EQ))
  pos = emit_bl_stub(buf, pos, stub_malloc_off, user_code_off)
  // Trap if _malloc returned NULL.
  pos = a64_emit_u32(buf, pos, a64_cbnz(true, 0u32, 8i32))
  a64_emit_u32(buf, pos, A64_BRK_1)
}

// Checked `16 + count * elem_sz` -> `_malloc`, trapping on overflow or NULL.
// Stores fat slice header `(hdr + 16, count)` at `[hdr + 0..16]`.
// Returns `hdr` pointer in `x0` (data starts at `x0 + 16`).
pub fn a64_rt_emit_checked_malloc_fat(
  buf: &mut [u8], pos_in: usize, cnt_reg: u32, elem_sz: u32,
  stub_malloc_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = pos_in
  let esz: u64 = if elem_sz == 0u32 { 1u64 } else { elem_sz as u64 }
  // Ensure cnt * esz <= u64::MAX - 16 so adding 16-byte header cannot wrap.
  let max_cnt: u64 = (0xFFFFFFFFFFFFFFFFu64 - 16u64) / esz
  pos = a64_emit_imm64(buf, pos, 16u32, max_cnt)
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, cnt_reg, 16u32))
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LS, 8i32))
  pos = a64_emit_u32(buf, pos, A64_BRK_1)
  if esz == 1u64 {
    pos = a64_emit_u32(buf, pos, a64_add_imm(true, 0u32, cnt_reg, 16u32, false))
  } else {
    pos = a64_emit_imm64(buf, pos, 16u32, esz)
    pos = a64_emit_u32(buf, pos, a64_mul(true, 0u32, cnt_reg, 16u32))
    pos = a64_emit_u32(buf, pos, a64_add_imm(true, 0u32, 0u32, 16u32, false))
  }
  pos = emit_bl_stub(buf, pos, stub_malloc_off, user_code_off)
  pos = a64_emit_u32(buf, pos, a64_cbnz(true, 0u32, 8i32))
  pos = a64_emit_u32(buf, pos, A64_BRK_1)
  // Store data_ptr = hdr + 16 at [hdr+0]; caller writes cnt at [hdr+8] (x17 is clobbered by _malloc).
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 16u32, 0u32, 16u32, false))
  a64_emit_u32(buf, pos, a64_str_x_uoff(16u32, 0u32, 0u32))
}

// Formats unsigned 64-bit integer `val_reg` as lowercase/uppercase hex into `[buf_reg..buf_reg+24]`,
// zero-padded to at least `min_width` digits (capped at 16). Returns `x0 = start_ptr`, `x1 = len`.
pub fn a64_rt_emit_format_hex_pad(
  buf: &mut [u8], pos_in: usize, val_reg: u32, buf_reg: u32, min_width: u32, upper: bool
) -> usize {
  let mut pos: usize = pos_in
  let alpha_base: u32 = if upper { 55u32 } else { 87u32 } // 'A'-10 = 55, 'a'-10 = 87
  let mw: u64 = if min_width > 16u32 { 16u64 } else { min_width as u64 }
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, val_reg))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 10u32, buf_reg, 24u32, false))
  pos = a64_emit_imm64(buf, pos, 14u32, 0u64)
  pos = a64_emit_imm64(buf, pos, 15u32, 4u64)
  let loop_pos: usize = pos
  pos = a64_emit_imm64(buf, pos, 16u32, 15u64)
  pos = a64_emit_u32(buf, pos, a64_and_reg(true, 13u32, 9u32, 16u32))
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 13u32, 10u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 13u32, 48u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 12u32, 13u32, alpha_base, false))
  pos = a64_emit_u32(buf, pos, a64_csel(true, 13u32, 11u32, 12u32, A64_CC))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 10u32, 10u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(13u32, 10u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 14u32, 14u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_lsr_reg(true, 9u32, 9u32, 15u32))
  // Continue while x9 != 0 OR x14 < min_width.
  let cbnz_pos: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbnz(true, 9u32, (loop_pos as i32) - (cbnz_pos as i32)))
  if mw > 1u64 {
    pos = a64_emit_imm64(buf, pos, 16u32, mw)
    pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 14u32, 16u32))
    pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CC, (loop_pos as i32) - (pos as i32)))
  }
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, 10u32))
  a64_emit_u32(buf, pos, a64_mov_reg(true, 1u32, 14u32))
}

// Loads pointer from frame `slot_off`; if non-NULL, zeroes the slot first (no double-free)
// and calls `_free`.
pub fn a64_rt_emit_safe_free_slot(
  buf: &mut [u8], pos_in: usize, slot_off: u32,
  stub_free_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = a64_emit_load_slot(buf, pos_in, 0u32, slot_off)
  let cbz_pos: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 0u32, 0i32))
  pos = a64_emit_imm64(buf, pos, 9u32, 0u64)
  pos = a64_emit_store_slot(buf, pos, 9u32, slot_off)
  pos = emit_bl_stub(buf, pos, stub_free_off, user_code_off)
  let end_pos: usize = pos
  let delta: i32 = (end_pos - cbz_pos) as i32
  let _ok: bool = buf.len() >= cbz_pos + 4usize
  let _p: usize = a64_emit_u32(buf, cbz_pos, a64_cbz(true, 0u32, delta))
  end_pos
}

// Fills `cnt_reg` elements of width `elem_sz` (1, 2, 4, or 8 bytes) at `dst_reg` with `val_reg`.
// Uses caller-saved temps x9 (ptr), x10 (remaining), x11 (val).
pub fn a64_rt_emit_memset_elem(
  buf: &mut [u8], pos_in: usize, dst_reg: u32, cnt_reg: u32, elem_sz: u32, val_reg: u32
) -> usize {
  let mut pos: usize = pos_in
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, dst_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, cnt_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, val_reg))
  // Skip loop if count == 0: jump over 4 insns (16 bytes) -> offset +20.
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 10u32, 20i32))
  let loop_pos: usize = pos
  if elem_sz == 1u32 {
    pos = a64_emit_u32(buf, pos, a64_strb_uoff(11u32, 9u32, 0u32))
    pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 1u32, false))
  } else if elem_sz == 2u32 {
    pos = a64_emit_u32(buf, pos, a64_strh_uoff(11u32, 9u32, 0u32))
    pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 2u32, false))
  } else if elem_sz == 4u32 {
    pos = a64_emit_u32(buf, pos, a64_str_w_uoff(11u32, 9u32, 0u32))
    pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 4u32, false))
  } else {
    pos = a64_emit_u32(buf, pos, a64_str_x_uoff(11u32, 9u32, 0u32))
    pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 8u32, false))
  }
  pos = a64_emit_u32(buf, pos, a64_subs_imm(true, 10u32, 10u32, 1u32, false))
  let back: i32 = (loop_pos as i32) - (pos as i32)
  a64_emit_u32(buf, pos, a64_b_cond(A64_NE, back))
}

// Copies `len_reg` bytes from `src_reg` to `dst_reg` (non-overlapping).
// Uses x9 (dst), x10 (src), x11 (rem), x12 (byte).
pub fn a64_rt_emit_memcpy_bytes(
  buf: &mut [u8], pos_in: usize, dst_reg: u32, src_reg: u32, len_reg: u32
) -> usize {
  let mut pos: usize = pos_in
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, dst_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, src_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, len_reg))
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 11u32, 28i32))
  let loop_pos: usize = pos
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(12u32, 10u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(12u32, 9u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 10u32, 10u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_subs_imm(true, 11u32, 11u32, 1u32, false))
  let back: i32 = (loop_pos as i32) - (pos as i32)
  a64_emit_u32(buf, pos, a64_b_cond(A64_NE, back))
}

// Bounds-checked subslice `(base_ptr, base_len)[start..end]` -> `(out_ptr, out_len)`.
// Traps with `brk #1` if `start > end` or `end > base_len` (unsigned).
pub fn a64_rt_emit_subslice(
  buf: &mut [u8], pos_in: usize,
  base_ptr_reg: u32, base_len_reg: u32, start_reg: u32, end_reg: u32, elem_sz: u32,
  out_ptr_reg: u32, out_len_reg: u32
) -> usize {
  let mut pos: usize = pos_in
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, start_reg, end_reg))
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LS, 8i32))
  pos = a64_emit_u32(buf, pos, A64_BRK_1)
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, end_reg, base_len_reg))
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LS, 8i32))
  pos = a64_emit_u32(buf, pos, A64_BRK_1)
  pos = a64_emit_u32(buf, pos, a64_sub_reg(true, out_len_reg, end_reg, start_reg))
  if elem_sz <= 1u32 {
    pos = a64_emit_u32(buf, pos, a64_add_reg(true, out_ptr_reg, base_ptr_reg, start_reg))
  } else {
    pos = a64_emit_imm64(buf, pos, 16u32, elem_sz as u64)
    pos = a64_emit_u32(buf, pos, a64_mul(true, 16u32, start_reg, 16u32))
    pos = a64_emit_u32(buf, pos, a64_add_reg(true, out_ptr_reg, base_ptr_reg, 16u32))
  }
  pos
}

// Writes `len_reg` bytes at `ptr_reg` to file descriptor `fd` via `_write_stub`.
// Uses x16/x17 to avoid clobbering when ptr_reg/len_reg alias x0/x1/x2.
pub fn a64_rt_emit_write_reg(
  buf: &mut [u8], pos_in: usize, fd: u64, ptr_reg: u32, len_reg: u32,
  stub_write_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 16u32, ptr_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 17u32, len_reg))
  pos = a64_emit_imm64(buf, pos, 0u32, fd)
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 1u32, 16u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 2u32, 17u32))
  emit_bl_stub(buf, pos, stub_write_off, user_code_off)
}

// Reads up to `len_reg` bytes from stdin (fd 0) into `ptr_reg` via `_read_stub`.
// Returns signed byte count in x0 (-1 on error, 0 on EOF).
pub fn a64_rt_emit_read_stdin(
  buf: &mut [u8], pos_in: usize, ptr_reg: u32, len_reg: u32,
  stub_read_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 16u32, ptr_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 17u32, len_reg))
  pos = a64_emit_imm64(buf, pos, 0u32, 0u64)
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 1u32, 16u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 2u32, 17u32))
  emit_bl_stub(buf, pos, stub_read_off, user_code_off)
}

// Formats unsigned 64-bit integer `val_reg` as decimal ASCII into `[buf_reg..buf_reg+24]`.
// Returns `x0 = start_ptr`, `x1 = byte_len`.
// Uses x9..x14.
pub fn a64_rt_emit_format_u64(buf: &mut [u8], pos_in: usize, val_reg: u32, buf_reg: u32) -> usize {
  let mut pos: usize = pos_in
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, val_reg))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 10u32, buf_reg, 24u32, false))
  pos = a64_emit_imm64(buf, pos, 11u32, 10u64)
  pos = a64_emit_imm64(buf, pos, 14u32, 0u64)
  let loop_pos: usize = pos
  pos = a64_emit_u32(buf, pos, a64_udiv(true, 12u32, 9u32, 11u32))
  pos = a64_emit_u32(buf, pos, a64_msub(true, 13u32, 12u32, 11u32, 9u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 13u32, 13u32, 48u32, false))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 10u32, 10u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(13u32, 10u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 14u32, 14u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, 12u32))
  let back: i32 = (loop_pos as i32) - (pos as i32)
  pos = a64_emit_u32(buf, pos, a64_cbnz(true, 9u32, back))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, 10u32))
  a64_emit_u32(buf, pos, a64_mov_reg(true, 1u32, 14u32))
}

// Formats signed 64-bit integer `val_reg` (including i64::MIN) as decimal ASCII
// into `[buf_reg..buf_reg+24]`. Returns `x0 = start_ptr`, `x1 = byte_len`.
// Uses x9..x15.
pub fn a64_rt_emit_format_i64(buf: &mut [u8], pos_in: usize, val_reg: u32, buf_reg: u32) -> usize {
  let mut pos: usize = pos_in
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, val_reg))
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 9u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_cset(true, 15u32, 4u32)) // MI = negative
  // If negative, negate (wrapping two's complement handles i64::MIN -> 2^63).
  pos = a64_emit_u32(buf, pos, a64_neg_reg(true, 12u32, 9u32))
  pos = a64_emit_u32(buf, pos, a64_csel(true, 9u32, 12u32, 9u32, 4u32)) // MI
  pos = a64_rt_emit_format_u64(buf, pos, 9u32, buf_reg)
  // Prepend '-' (45) if x15 != 0. Skip 4 insns (16 bytes) -> offset +20.
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 15u32, 20i32))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 0u32, 0u32, 1u32, false))
  pos = a64_emit_imm64(buf, pos, 13u32, 45u64)
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(13u32, 0u32, 0u32))
  a64_emit_u32(buf, pos, a64_add_imm(true, 1u32, 1u32, 1u32, false))
}

// Formats IEEE-754 f64 bits in `bits_reg` as fixed 6-decimal ASCII into `[buf_reg..buf_reg+64]`.
// Handles NaN, inf, -inf, negative zero/values, and normal finite values with |x| < 2^63.
// Returns `x0 = start_ptr`, `x1 = byte_len`.
pub fn a64_rt_emit_format_f64_6dec(buf: &mut [u8], pos_in: usize, bits_reg: u32, buf_reg: u32) -> usize {
  let mut pos: usize = pos_in
  // x15 = sign bit (bits >> 63), x14 = biased exp ((bits >> 52) & 0x7FF), x13 = mantissa
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, bits_reg))
  pos = a64_emit_imm64(buf, pos, 16u32, 63u64)
  pos = a64_emit_u32(buf, pos, a64_lsr_reg(true, 15u32, 9u32, 16u32))
  pos = a64_emit_imm64(buf, pos, 16u32, 52u64)
  pos = a64_emit_u32(buf, pos, a64_lsr_reg(true, 14u32, 9u32, 16u32))
  pos = a64_emit_imm64(buf, pos, 16u32, 0x7FFu64)
  pos = a64_emit_u32(buf, pos, a64_and_reg(true, 14u32, 14u32, 16u32))
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 14u32, 0x7FFu32))
  let finite_br: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_NE, 0i32))
  // Special case: exp == 0x7FF -> NaN or (-)inf
  pos = a64_emit_imm64(buf, pos, 16u32, 0x000FFFFFFFFFFFFFu64)
  pos = a64_emit_u32(buf, pos, a64_and_reg(true, 13u32, 9u32, 16u32))
  let inf_br: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 13u32, 0i32))
  // NaN
  pos = a64_emit_imm64(buf, pos, 10u32, 78u64)
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, buf_reg, 0u32))
  pos = a64_emit_imm64(buf, pos, 10u32, 97u64)
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, buf_reg, 1u32))
  pos = a64_emit_imm64(buf, pos, 10u32, 78u64)
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, buf_reg, 2u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, buf_reg))
  pos = a64_emit_imm64(buf, pos, 1u32, 3u64)
  let done_nan: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))

  // Inf / -Inf
  let inf_lbl: usize = pos
  let _p_inf: usize = a64_emit_u32(buf, inf_br, a64_cbz(true, 13u32, (inf_lbl - inf_br) as i32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, buf_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, buf_reg))
  pos = a64_emit_imm64(buf, pos, 1u32, 3u64)
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 15u32, 20i32))
  pos = a64_emit_imm64(buf, pos, 10u32, 45u64) // '-'
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 11u32, 1u32, false))
  pos = a64_emit_imm64(buf, pos, 1u32, 4u64)
  pos = a64_emit_imm64(buf, pos, 10u32, 105u64) // 'i'
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, 11u32, 0u32))
  pos = a64_emit_imm64(buf, pos, 10u32, 110u64) // 'n'
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, 11u32, 1u32))
  pos = a64_emit_imm64(buf, pos, 10u32, 102u64) // 'f'
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, 11u32, 2u32))
  let done_inf: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))

  // Finite: d0 = fabs(bits), x12 = trunc(d0), frac = (d0 - ucvtf(x12)) * 1000000.0
  let fin_lbl: usize = pos
  let _p_fin: usize = a64_emit_u32(buf, finite_br, a64_b_cond(A64_NE, (fin_lbl - finite_br) as i32))
  pos = a64_emit_u32(buf, pos, a64_fmov_d_from_x(0u32, 9u32))
  pos = a64_emit_u32(buf, pos, a64_fabs_d(0u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_fcvtzs_x_from_d(12u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_ucvtf_d_from_x(1u32, 12u32))
  pos = a64_emit_u32(buf, pos, a64_fsub_d(0u32, 0u32, 1u32))
  pos = a64_emit_imm64(buf, pos, 16u32, 0x412E848000000000u64) // 1000000.0
  pos = a64_emit_u32(buf, pos, a64_fmov_d_from_x(1u32, 16u32))
  pos = a64_emit_u32(buf, pos, a64_fmul_d(0u32, 0u32, 1u32))
  // Add 0.5 before truncating so decimal values like -3.14159 round cleanly.
  pos = a64_emit_imm64(buf, pos, 16u32, 0x3FE0000000000000u64) // 0.5
  pos = a64_emit_u32(buf, pos, a64_fmov_d_from_x(1u32, 16u32))
  pos = a64_emit_u32(buf, pos, 0x1E612800u32) // fadd d0, d0, d1
  pos = a64_emit_u32(buf, pos, a64_fcvtzs_x_from_d(13u32, 0u32))
  // Carry into integer part if rounding pushed frac to 1000000 (e.g. 0.9999999 -> 1.000000).
  pos = a64_emit_imm64(buf, pos, 16u32, 1000000u64)
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 13u32, 16u32))
  let no_carry: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CC, 0i32))
  pos = a64_emit_imm64(buf, pos, 13u32, 0u64)
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 12u32, 12u32, 1u32, false))
  let nc_lbl: usize = pos
  let _pnc: usize = a64_emit_u32(buf, no_carry, a64_b_cond(A64_CC, (nc_lbl - no_carry) as i32))
  // Save frac(x13) and sign(x15) into buf+56 / buf+48? Wait: use x19-free scratch!
  // Save int part at [buf+56], frac at [buf+48], sign at [buf+40].
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, buf_reg, 40u32, false))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(15u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(13u32, 11u32, 8u32))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(12u32, 11u32, 16u32))
  // Actually format into buf+0.. using buf+0..24 for int part, then append '.' + 6 digits.
  // Keep x11 = buf_reg + 40 intact? format_u64 uses x9..x14! So use x17 = buf_reg.
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 17u32, buf_reg))
  // Format int part (x12) into [buf_reg..buf_reg+24] -> returns x0=start, x1=len
  pos = a64_rt_emit_format_u64(buf, pos, 12u32, 17u32)
  // Reload sign(x15) from [x17+40]
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 17u32, 40u32, false))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(15u32, 11u32, 0u32))
  // Prepend '-' if sign == 1
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 15u32, 20i32))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 0u32, 0u32, 1u32, false))
  pos = a64_emit_imm64(buf, pos, 10u32, 45u64)
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, 0u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 1u32, 1u32, 1u32, false))
  // Append '.' at x0 + x1 (which is buf_reg + 24!)
  pos = a64_emit_u32(buf, pos, a64_add_reg(true, 9u32, 0u32, 1u32))
  pos = a64_emit_imm64(buf, pos, 10u32, 46u64) // '.'
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(10u32, 9u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 1u32, 1u32, 1u32, false))
  // Load frac from [x17+48] into x13 and emit 6 zero-padded digits right-to-left into [x9..x9+6].
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 17u32, 48u32, false))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(13u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 10u32, 9u32, 6u32, false))
  pos = a64_emit_imm64(buf, pos, 11u32, 10u64)
  pos = a64_emit_imm64(buf, pos, 14u32, 6u64)
  let frac_loop: usize = pos
  pos = a64_emit_u32(buf, pos, a64_udiv(true, 12u32, 13u32, 11u32))
  pos = a64_emit_u32(buf, pos, a64_msub(true, 15u32, 12u32, 11u32, 13u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 15u32, 15u32, 48u32, false))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 10u32, 10u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(15u32, 10u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 13u32, 12u32))
  pos = a64_emit_u32(buf, pos, a64_subs_imm(true, 14u32, 14u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_NE, (frac_loop as i32) - (pos as i32)))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 1u32, 1u32, 6u32, false))

  let done_lbl: usize = pos
  let _p_dn: usize = a64_emit_u32(buf, done_nan, a64_b((done_lbl - done_nan) as i32))
  let _p_di: usize = a64_emit_u32(buf, done_inf, a64_b((done_lbl - done_inf) as i32))
  done_lbl
}

// Compares two byte slices `(p1, l1)` and `(p2, l2)`. Returns 1 in x0 if equal, else 0.
pub fn a64_rt_emit_bytes_eq(
  buf: &mut [u8], pos_in: usize,
  p1_reg: u32, l1_reg: u32, p2_reg: u32, l2_reg: u32
) -> usize {
  let mut pos: usize = pos_in
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, p1_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, l1_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, p2_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 12u32, l2_reg))
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 10u32, 12u32))
  let len_ne: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_NE, 0i32))
  let zero_ok: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 10u32, 0i32))
  let loop_pos: usize = pos
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(13u32, 9u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(14u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 13u32, 14u32))
  let byte_ne: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_NE, 0i32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 11u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_subs_imm(true, 10u32, 10u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_NE, (loop_pos as i32) - (pos as i32)))
  let eq_lbl: usize = pos
  let _p0: usize = a64_emit_u32(buf, zero_ok, a64_cbz(true, 10u32, (eq_lbl - zero_ok) as i32))
  pos = a64_emit_imm64(buf, pos, 0u32, 1u64)
  let done_eq: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))
  let ne_lbl: usize = pos
  let _p1: usize = a64_emit_u32(buf, len_ne, a64_b_cond(A64_NE, (ne_lbl - len_ne) as i32))
  let _p2: usize = a64_emit_u32(buf, byte_ne, a64_b_cond(A64_NE, (ne_lbl - byte_ne) as i32))
  pos = a64_emit_imm64(buf, pos, 0u32, 0u64)
  let end_lbl: usize = pos
  let _p3: usize = a64_emit_u32(buf, done_eq, a64_b((end_lbl - done_eq) as i32))
  end_lbl
}

// Formats IEEE-754 f64 bits into `[buf_reg..buf_reg+64]`, trimming trailing fractional zeros
// and a trailing decimal point (e.g. -3.141590 -> -3.14159, 0.000000 -> 0).
// Returns `x0 = start_ptr`, `x1 = byte_len`.
pub fn a64_rt_emit_format_f64_trim(buf: &mut [u8], pos_in: usize, bits_reg: u32, buf_reg: u32) -> usize {
  let mut pos: usize = a64_rt_emit_format_f64_6dec(buf, pos_in, bits_reg, buf_reg)
  // Only trim when last byte is '0' or '.' (cannot match NaN / inf / -inf).
  let trim_loop: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 1u32, 1u32))
  let done_le1: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LS, 0i32))
  pos = a64_emit_u32(buf, pos, a64_add_reg(true, 9u32, 0u32, 1u32))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 9u32, 9u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(10u32, 9u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 10u32, 48u32)) // '0'
  let check_dot: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_NE, 0i32))
  // Scan backwards to confirm '.' exists before decrementing? Even simpler: check '.' only exists
  // because format_f64_6dec ALWAYS emits '.' for finite numbers! Stop immediately after trimming '.'.
  // Verify not trimming integer trailing zeros by stopping if we hit '.' OR checking '.' is still left of x9.
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 12u32, 9u32))
  let scan_dot: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 11u32, 12u32))
  let no_dot: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(13u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 13u32, 46u32)) // '.'
  let found_dot: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_EQ, 0i32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 11u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_b((scan_dot as i32) - (pos as i32)))
  let do_dec: usize = pos
  let _pf: usize = a64_emit_u32(buf, found_dot, a64_b_cond(A64_EQ, (do_dec - found_dot) as i32))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 1u32, 1u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_b((trim_loop as i32) - (pos as i32)))
  let chk_dot_lbl: usize = pos
  let _pc: usize = a64_emit_u32(buf, check_dot, a64_b_cond(A64_NE, (chk_dot_lbl - check_dot) as i32))
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 10u32, 46u32)) // '.'
  let done_not_dot: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_NE, 0i32))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 1u32, 1u32, 1u32, false))
  let end_lbl: usize = pos
  let _p1: usize = a64_emit_u32(buf, done_le1, a64_b_cond(A64_LS, (end_lbl - done_le1) as i32))
  let _p2: usize = a64_emit_u32(buf, no_dot, a64_b_cond(A64_CS, (end_lbl - no_dot) as i32))
  let _p3: usize = a64_emit_u32(buf, done_not_dot, a64_b_cond(A64_NE, (end_lbl - done_not_dot) as i32))
  end_lbl
}

// Copies `argv[idx_reg]` (using callee-saved x27=argc, x28=argv from _start) into
// `[dst_ptr_reg..dst_ptr_reg+dst_len_reg]`. Returns byte length in x0, or -1 if OOB / too long.
pub fn a64_rt_emit_cli_arg_bytes(
  buf: &mut [u8], pos_in: usize,
  idx_reg: u32, dst_ptr_reg: u32, dst_len_reg: u32
) -> usize {
  let mut pos: usize = pos_in
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 9u32, idx_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, dst_ptr_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, dst_len_reg))
  // Unsigned check: idx < argc (x27)
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 9u32, 27u32))
  let oob_br: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  // cstr = argv[idx] = [x28 + idx * 8]
  pos = a64_emit_imm64(buf, pos, 16u32, 8u64)
  pos = a64_emit_u32(buf, pos, a64_mul(true, 12u32, 9u32, 16u32))
  pos = a64_emit_u32(buf, pos, a64_add_reg(true, 12u32, 28u32, 12u32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(12u32, 12u32, 0u32))
  let null_br: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 12u32, 0i32))
  pos = a64_emit_imm64(buf, pos, 13u32, 0u64) // len = 0
  let copy_loop: usize = pos
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(14u32, 12u32, 0u32))
  let done_br: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 14u32, 0i32))
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 13u32, 11u32))
  let full_br: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(14u32, 10u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 12u32, 12u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 10u32, 10u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 13u32, 13u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_b((copy_loop as i32) - (pos as i32)))
  let ok_lbl: usize = pos
  let _pd: usize = a64_emit_u32(buf, done_br, a64_cbz(true, 14u32, (ok_lbl - done_br) as i32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, 13u32))
  let end_ok: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))
  let err_lbl: usize = pos
  let _po: usize = a64_emit_u32(buf, oob_br, a64_b_cond(A64_CS, (err_lbl - oob_br) as i32))
  let _pn: usize = a64_emit_u32(buf, null_br, a64_cbz(true, 12u32, (err_lbl - null_br) as i32))
  let _pf: usize = a64_emit_u32(buf, full_br, a64_b_cond(A64_CS, (err_lbl - full_br) as i32))
  pos = a64_emit_imm64(buf, pos, 0u32, 0xFFFFFFFFFFFFFFFFu64)
  let end_lbl: usize = pos
  let _pe: usize = a64_emit_u32(buf, end_ok, a64_b((end_lbl - end_ok) as i32))
  end_lbl
}

// Darwin ARM64 variadic `_open(path, flags, mode)`, `mode` goes on `[sp]`.
pub fn a64_rt_emit_open_darwin(
  buf: &mut [u8], pos_in: usize,
  path_reg: u32, flags_reg: u32, mode_reg: u32,
  stub_open_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 9u32, path_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, flags_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, mode_reg))
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 31u32, 31u32, 16u32, false))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(11u32, 31u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, 9u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 1u32, 10u32))
  pos = emit_bl_stub(buf, pos, stub_open_off, user_code_off)
  a64_emit_u32(buf, pos, a64_add_imm(true, 31u32, 31u32, 16u32, false))
}

pub fn a64_rt_emit_close_fd(
  buf: &mut [u8], pos_in: usize, fd_reg: u32,
  stub_close_off: usize, user_code_off: usize
) -> usize {
  let pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 0u32, fd_reg))
  emit_bl_stub(buf, pos, stub_close_off, user_code_off)
}

pub fn a64_rt_emit_lseek_fd(
  buf: &mut [u8], pos_in: usize,
  fd_reg: u32, off_reg: u32, whence_reg: u32,
  stub_lseek_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 9u32, fd_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, off_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 11u32, whence_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, 9u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 1u32, 10u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 2u32, 11u32))
  emit_bl_stub(buf, pos, stub_lseek_off, user_code_off)
}

// FD-backed read-only handle open (`path_ptr_reg`, `path_len_reg`).
// Copies path onto a temporary 4096-byte stack buffer, rejects len >= 4096 or embedded NUL,
// NUL-terminates, and calls Darwin `_open(path, O_RDONLY=0, 0)`. Returns fd >= 0 or -1.
pub fn a64_rt_emit_mmap_open_ro(
  buf: &mut [u8], pos_in: usize,
  path_ptr_reg: u32, path_len_reg: u32,
  stub_open_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 9u32, path_ptr_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, path_len_reg))
  pos = a64_emit_imm64(buf, pos, 16u32, 4096u64)
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 10u32, 16u32))
  let too_long: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  let null_ptr: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 9u32, 0i32))
  // Reserve 4096 B on stack (16-byte aligned).
  pos = a64_emit_u32(buf, pos, 0xCB3063FFu32) // sub sp, sp, x16 (extended reg, UXTX #0)
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 31u32, 0u32, false)) // x11 = sp
  pos = a64_emit_imm64(buf, pos, 12u32, 0u64) // i = 0
  let copy_loop: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 12u32, 10u32))
  let copy_done: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(13u32, 9u32, 0u32))
  let has_nul: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 13u32, 0i32))
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(13u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 11u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 12u32, 12u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_b((copy_loop as i32) - (pos as i32)))
  let done_lbl: usize = pos
  let _pd: usize = a64_emit_u32(buf, copy_done, a64_b_cond(A64_CS, (done_lbl - copy_done) as i32))
  pos = a64_emit_imm64(buf, pos, 13u32, 0u64)
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(13u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 4u32, 31u32, 0u32, false)) // x4 = sp
  pos = a64_emit_imm64(buf, pos, 5u32, 0u64)
  pos = a64_emit_imm64(buf, pos, 6u32, 0u64)
  pos = a64_rt_emit_open_darwin(buf, pos, 4u32, 5u32, 6u32, stub_open_off, user_code_off)
  pos = a64_emit_imm64(buf, pos, 16u32, 4096u64)
  pos = a64_emit_u32(buf, pos, 0x8B3063FFu32) // add sp, sp, x16 (extended reg, UXTX #0)
  let ok_end: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))
  // Embedded NUL path (must restore sp!)
  let nul_lbl: usize = pos
  let _pn: usize = a64_emit_u32(buf, has_nul, a64_cbz(true, 13u32, (nul_lbl - has_nul) as i32))
  pos = a64_emit_imm64(buf, pos, 16u32, 4096u64)
  pos = a64_emit_u32(buf, pos, 0x8B3063FFu32) // add sp, sp, x16
  // Fail-closed -1 path
  let err_lbl: usize = pos
  let _pt: usize = a64_emit_u32(buf, too_long, a64_b_cond(A64_CS, (err_lbl - too_long) as i32))
  let _pp: usize = a64_emit_u32(buf, null_ptr, a64_cbz(true, 9u32, (err_lbl - null_ptr) as i32))
  pos = a64_emit_imm64(buf, pos, 0u32, 0xFFFFFFFFFFFFFFFFu64)
  let end_lbl: usize = pos
  let _pe: usize = a64_emit_u32(buf, ok_end, a64_b((end_lbl - ok_end) as i32))
  end_lbl
}

// FD-backed slice read: seeks to `off_reg` (SEEK_SET=0) and reads `dst_len_reg` bytes into `dst_ptr_reg`.
// Returns bytes read >= 0, or -1 on negative fd/off or lseek/read failure.
pub fn a64_rt_emit_mmap_read_slice(
  buf: &mut [u8], pos_in: usize,
  fd_reg: u32, off_reg: u32, dst_ptr_reg: u32, dst_len_reg: u32,
  stub_lseek_off: usize, stub_read_off: usize, user_code_off: usize
) -> usize {
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 12u32, fd_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 13u32, off_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 14u32, dst_ptr_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 15u32, dst_len_reg))
  // Preserve across bl _lseek using temporary 32-byte stack frame (16-byte aligned).
  pos = a64_emit_u32(buf, pos, a64_sub_imm(true, 31u32, 31u32, 32u32, false))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(12u32, 31u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(14u32, 31u32, 8u32))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(15u32, 31u32, 16u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 0u32, 12u32))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 1u32, 13u32))
  pos = a64_emit_imm64(buf, pos, 2u32, 0u64) // SEEK_SET
  pos = emit_bl_stub(buf, pos, stub_lseek_off, user_code_off)
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 0u32, 0u32))
  let seek_bad: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LT, 0i32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(0u32, 31u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(1u32, 31u32, 8u32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(2u32, 31u32, 16u32))
  pos = emit_bl_stub(buf, pos, stub_read_off, user_code_off)
  let ok_end: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))
  let err_lbl: usize = pos
  let _ps: usize = a64_emit_u32(buf, seek_bad, a64_b_cond(A64_LT, (err_lbl - seek_bad) as i32))
  pos = a64_emit_imm64(buf, pos, 0u32, 0xFFFFFFFFFFFFFFFFu64)
  let end_lbl: usize = pos
  let _pe: usize = a64_emit_u32(buf, ok_end, a64_b((end_lbl - ok_end) as i32))
  a64_emit_u32(buf, end_lbl, a64_add_imm(true, 31u32, 31u32, 32u32, false))
}

// Copies path onto a temporary 4096-byte stack buffer, rejects len >= 4096 or embedded NUL,
// NUL-terminates, opens with Darwin O_WRONLY|O_CREAT|O_TRUNC (0x0601, mode 0644=420),
// writes `data_len_reg` packed bytes from `data_ptr_reg` in a short-write loop, and closes fd.
// Returns bytes written >= 0, or -1 on invalid path or open/write failure.
pub fn a64_rt_emit_write_file_bytes(
  buf: &mut [u8], pos_in: usize,
  path_ptr_reg: u32, path_len_reg: u32,
  data_ptr_reg: u32, data_len_reg: u32,
  stub_open_off: usize, stub_write_off: usize, stub_close_off: usize, user_code_off: usize
) -> usize {
  // Stash args into scratch registers before adjusting sp.
  let mut pos: usize = a64_emit_u32(buf, pos_in, a64_mov_reg(true, 9u32, path_ptr_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 10u32, path_len_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 14u32, data_ptr_reg))
  pos = a64_emit_u32(buf, pos, a64_mov_reg(true, 15u32, data_len_reg))
  // Validate path_len < 4096 and path_ptr != 0.
  pos = a64_emit_imm64(buf, pos, 16u32, 4096u64)
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 10u32, 16u32))
  let too_long: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  let null_ptr: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 9u32, 0i32))
  // Allocate 4128B (32B header + 4096B path buffer), 16-byte aligned.
  pos = a64_emit_imm64(buf, pos, 16u32, 4128u64)
  pos = a64_emit_u32(buf, pos, 0xCB3063FFu32) // sub sp, sp, x16
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(14u32, 31u32, 0u32)) // [sp+0] = data_ptr
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(15u32, 31u32, 8u32)) // [sp+8] = data_len
  // Copy path to sp+32, rejecting embedded NUL.
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 31u32, 32u32, false)) // x11 = sp+32
  pos = a64_emit_imm64(buf, pos, 12u32, 0u64) // i = 0
  let copy_loop: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 12u32, 10u32))
  let copy_done: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  pos = a64_emit_u32(buf, pos, a64_ldrb_uoff(13u32, 9u32, 0u32))
  let has_nul: usize = pos
  pos = a64_emit_u32(buf, pos, a64_cbz(true, 13u32, 0i32))
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(13u32, 11u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 9u32, 9u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 11u32, 11u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 12u32, 12u32, 1u32, false))
  pos = a64_emit_u32(buf, pos, a64_b((copy_loop as i32) - (pos as i32)))
  let done_lbl: usize = pos
  let _pd: usize = a64_emit_u32(buf, copy_done, a64_b_cond(A64_CS, (done_lbl - copy_done) as i32))
  pos = a64_emit_imm64(buf, pos, 13u32, 0u64)
  pos = a64_emit_u32(buf, pos, a64_strb_uoff(13u32, 11u32, 0u32))
  // open(sp+32, O_WRONLY|O_CREAT|O_TRUNC=0x0601, 0644=420)
  pos = a64_emit_u32(buf, pos, a64_add_imm(true, 4u32, 31u32, 32u32, false))
  pos = a64_emit_imm64(buf, pos, 5u32, 0x0601u64)
  pos = a64_emit_imm64(buf, pos, 6u32, 420u64)
  pos = a64_rt_emit_open_darwin(buf, pos, 4u32, 5u32, 6u32, stub_open_off, user_code_off)
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 0u32, 0u32))
  let open_bad: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LT, 0i32))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(0u32, 31u32, 16u32)) // [sp+16] = fd
  pos = a64_emit_imm64(buf, pos, 12u32, 0u64)
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(12u32, 31u32, 24u32)) // [sp+24] = done
  // Short-write loop
  let wr_loop: usize = pos
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(12u32, 31u32, 8u32)) // data_len
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(13u32, 31u32, 24u32)) // done
  pos = a64_emit_u32(buf, pos, a64_cmp_reg(true, 13u32, 12u32))
  let wr_done: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_CS, 0i32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(0u32, 31u32, 16u32)) // fd
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(14u32, 31u32, 0u32)) // data_ptr
  pos = a64_emit_u32(buf, pos, a64_add_reg(true, 1u32, 14u32, 13u32)) // data_ptr + done
  pos = a64_emit_u32(buf, pos, a64_sub_reg(true, 2u32, 12u32, 13u32)) // data_len - done
  pos = emit_bl_stub(buf, pos, stub_write_off, user_code_off)
  pos = a64_emit_u32(buf, pos, a64_cmp_imm(true, 0u32, 0u32))
  let wr_bad: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b_cond(A64_LE, 0i32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(13u32, 31u32, 24u32))
  pos = a64_emit_u32(buf, pos, a64_add_reg(true, 13u32, 13u32, 0u32))
  pos = a64_emit_u32(buf, pos, a64_str_x_uoff(13u32, 31u32, 24u32))
  pos = a64_emit_u32(buf, pos, a64_b((wr_loop as i32) - (pos as i32)))
  // Success: close(fd) and return data_len
  let close_ok: usize = pos
  let _pwd: usize = a64_emit_u32(buf, wr_done, a64_b_cond(A64_CS, (close_ok - wr_done) as i32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(0u32, 31u32, 16u32))
  pos = emit_bl_stub(buf, pos, stub_close_off, user_code_off)
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(0u32, 31u32, 8u32))
  let ok_end: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))
  // Write error: close(fd) and return -1
  let close_err: usize = pos
  let _pwb: usize = a64_emit_u32(buf, wr_bad, a64_b_cond(A64_LE, (close_err - wr_bad) as i32))
  pos = a64_emit_u32(buf, pos, a64_ldr_x_uoff(0u32, 31u32, 16u32))
  pos = emit_bl_stub(buf, pos, stub_close_off, user_code_off)
  // Embedded NUL or open error (sp still allocated!)
  let sp_err: usize = pos
  let _pn: usize = a64_emit_u32(buf, has_nul, a64_cbz(true, 13u32, (sp_err - has_nul) as i32))
  let _po: usize = a64_emit_u32(buf, open_bad, a64_b_cond(A64_LT, (sp_err - open_bad) as i32))
  pos = a64_emit_imm64(buf, pos, 0u32, 0xFFFFFFFFFFFFFFFFu64)
  let ok_sp: usize = pos
  let _pe: usize = a64_emit_u32(buf, ok_end, a64_b((ok_sp - ok_end) as i32))
  pos = a64_emit_imm64(buf, pos, 16u32, 4128u64)
  pos = a64_emit_u32(buf, pos, 0x8B3063FFu32) // add sp, sp, x16
  let done_all: usize = pos
  pos = a64_emit_u32(buf, pos, a64_b(0i32))
  // Pre-alloc error (sp NOT adjusted)
  let pre_err: usize = pos
  let _pt: usize = a64_emit_u32(buf, too_long, a64_b_cond(A64_CS, (pre_err - too_long) as i32))
  let _pp: usize = a64_emit_u32(buf, null_ptr, a64_cbz(true, 9u32, (pre_err - null_ptr) as i32))
  pos = a64_emit_imm64(buf, pos, 0u32, 0xFFFFFFFFFFFFFFFFu64)
  let end_lbl: usize = pos
  let _pda: usize = a64_emit_u32(buf, done_all, a64_b((end_lbl - done_all) as i32))
  end_lbl
}
