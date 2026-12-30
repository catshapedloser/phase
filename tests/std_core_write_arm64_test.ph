// Self-test & instruction emitter for std/core/write_arm64.ph (writer-core).
// Emits 340+ distinct ARM64 instructions covering:
//   - small & big 64-bit immediates (movz/movn/movk/emit_imm64)
//   - arithmetic, multiply, divide, logic, shifts (32-bit & 64-bit)
//   - comparisons, csel, csinc, cset (all cond codes EQ..AL)
//   - casts (sbfm/ubfm/sxtb/sxth/sxtw/uxtb/uxth/uxtw)
//   - memory & stack frame slots (incl. >256B scratch fallback)
//   - prologue/epilogue (small & large frames)
//   - branches & calls (nop, b, bl, b_cond, cbz, cbnz, br, blr, ret, patch_branch)
//   - far branches (+/-2MB, +/-16MB, +/-64MB)
//   - >8 inputs (AAPCS64 args 0..13 load & store_out_arg)
//
// Outputs raw little-endian ARM64 machine code bytes to stdout when run.

use std::core::write_arm64;

extern "C" {
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
}

fn emit_all(buf: &mut [u8]) -> usize {
  let mut p = 0usize

  // 1. Moves: movz, movn, movk, mov_reg (64-bit & 32-bit, hw lanes 0..3)
  p = a64_emit_u32(buf, p, a64_movz(true, 0u32, 0x0000u32, 0u32))
  p = a64_emit_u32(buf, p, a64_movz(true, 1u32, 0x1234u32, 0u32))
  p = a64_emit_u32(buf, p, a64_movz(true, 2u32, 0x5678u32, 1u32))
  p = a64_emit_u32(buf, p, a64_movz(true, 3u32, 0x9ABCu32, 2u32))
  p = a64_emit_u32(buf, p, a64_movz(true, 4u32, 0xDEF0u32, 3u32))
  p = a64_emit_u32(buf, p, a64_movz(false, 5u32, 0x1357u32, 0u32))
  p = a64_emit_u32(buf, p, a64_movz(false, 6u32, 0x2468u32, 1u32))
  p = a64_emit_u32(buf, p, a64_movn(true, 7u32, 0x0000u32, 0u32))
  p = a64_emit_u32(buf, p, a64_movn(true, 8u32, 0x00FFu32, 1u32))
  p = a64_emit_u32(buf, p, a64_movn(true, 9u32, 0x0F0Fu32, 2u32))
  p = a64_emit_u32(buf, p, a64_movn(true, 10u32, 0xF0F0u32, 3u32))
  p = a64_emit_u32(buf, p, a64_movn(false, 11u32, 0x0001u32, 0u32))
  p = a64_emit_u32(buf, p, a64_movn(false, 12u32, 0x0002u32, 1u32))
  p = a64_emit_u32(buf, p, a64_movk(true, 13u32, 0xAAAAu32, 0u32))
  p = a64_emit_u32(buf, p, a64_movk(true, 14u32, 0xBBBBu32, 1u32))
  p = a64_emit_u32(buf, p, a64_movk(true, 15u32, 0xCCCCu32, 2u32))
  p = a64_emit_u32(buf, p, a64_movk(true, 19u32, 0xDDDDu32, 3u32))
  p = a64_emit_u32(buf, p, a64_movk(false, 20u32, 0x1111u32, 0u32))
  p = a64_emit_u32(buf, p, a64_movk(false, 21u32, 0x2222u32, 1u32))
  p = a64_emit_u32(buf, p, a64_mov_reg(true, 0u32, 1u32))
  p = a64_emit_u32(buf, p, a64_mov_reg(true, 2u32, 19u32))
  p = a64_emit_u32(buf, p, a64_mov_reg(false, 3u32, 4u32))
  p = a64_emit_u32(buf, p, a64_mov_reg(false, 5u32, 20u32))

  // 2. Big 64-bit immediates via a64_emit_imm64
  p = a64_emit_imm64(buf, p, 0u32, 0u64)
  p = a64_emit_imm64(buf, p, 1u32, 0xFFFFFFFFFFFFFFFFu64)
  p = a64_emit_imm64(buf, p, 2u32, 0x1234u64)
  p = a64_emit_imm64(buf, p, 3u32, 0xFFFFFFFFFFFF1234u64)
  p = a64_emit_imm64(buf, p, 4u32, 0xFFFF1234FFFF5678u64)
  p = a64_emit_imm64(buf, p, 5u32, 0x8000000000000000u64)
  p = a64_emit_imm64(buf, p, 6u32, 0x0123456789ABCDEFu64)
  p = a64_emit_imm64(buf, p, 7u32, 0xDEADBEEFCAFEBABEu64)
  p = a64_emit_imm64(buf, p, 8u32, 0x0000FFFF0000FFFFu64)
  p = a64_emit_imm64(buf, p, 9u32, 0xFFFF0000FFFF0000u64)
  p = a64_emit_imm64(buf, p, 10u32, 0x0000000012345678u64)
  p = a64_emit_imm64(buf, p, 11u32, 0x1234000000000000u64)
  p = a64_emit_imm64(buf, p, 12u32, 0x7FFFFFFFFFFFFFFFu64)
  p = a64_emit_imm64(buf, p, 13u32, 0xFFFFFFFF80000000u64)

  // 3. Arithmetic immediate (64-bit & 32-bit, shift12 false/true)
  let mut i = 0u32
  while i < 8u32 {
    let rd = i
    let rn = i + 1u32
    let imm = 1u32 + i * 17u32
    p = a64_emit_u32(buf, p, a64_add_imm(true, rd, rn, imm, false))
    p = a64_emit_u32(buf, p, a64_add_imm(true, rd, rn, imm, true))
    p = a64_emit_u32(buf, p, a64_add_imm(false, rd, rn, imm, false))
    p = a64_emit_u32(buf, p, a64_sub_imm(true, rd, rn, imm, false))
    p = a64_emit_u32(buf, p, a64_sub_imm(true, rd, rn, imm, true))
    p = a64_emit_u32(buf, p, a64_sub_imm(false, rd, rn, imm, false))
    p = a64_emit_u32(buf, p, a64_adds_imm(true, rd, rn, imm, false))
    p = a64_emit_u32(buf, p, a64_subs_imm(true, rd, rn, imm, false))
    i = i + 1u32
  }

  // 4. Arithmetic register, mul, madd, msub, div, logic, shifts (64 & 32)
  i = 0u32
  while i < 4u32 {
    let rd = i
    let rn = i + 4u32
    let rm = i + 8u32
    let ra = i + 12u32
    p = a64_emit_u32(buf, p, a64_add_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_add_reg(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_sub_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_sub_reg(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_adds_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_subs_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_neg_reg(true, rd, rm))
    p = a64_emit_u32(buf, p, a64_neg_reg(false, rd, rm))
    p = a64_emit_u32(buf, p, a64_mul(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_mul(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_madd(true, rd, rn, rm, ra))
    p = a64_emit_u32(buf, p, a64_msub(true, rd, rn, rm, ra))
    p = a64_emit_u32(buf, p, a64_udiv(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_udiv(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_sdiv(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_sdiv(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_and_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_and_reg(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_orr_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_orr_reg(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_eor_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_eor_reg(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_lsl_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_lsl_reg(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_lsr_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_lsr_reg(false, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_asr_reg(true, rd, rn, rm))
    p = a64_emit_u32(buf, p, a64_asr_reg(false, rd, rn, rm))
    i = i + 1u32
  }

  // 5. Comparisons, csel, csinc, cset (all cond codes 0..14)
  p = a64_emit_u32(buf, p, a64_cmp_reg(true, 0u32, 1u32))
  p = a64_emit_u32(buf, p, a64_cmp_reg(false, 2u32, 3u32))
  p = a64_emit_u32(buf, p, a64_cmp_imm(true, 4u32, 0u32))
  p = a64_emit_u32(buf, p, a64_cmp_imm(true, 5u32, 42u32))
  p = a64_emit_u32(buf, p, a64_cmp_imm(false, 6u32, 255u32))
  p = a64_emit_u32(buf, p, a64_cmn_imm(true, 7u32, 16u32))
  p = a64_emit_u32(buf, p, a64_cmn_imm(false, 8u32, 1u32))
  i = 0u32
  while i <= 14u32 {
    p = a64_emit_u32(buf, p, a64_csel(true, i, i + 1u32, i + 2u32, i))
    p = a64_emit_u32(buf, p, a64_csinc(false, i, i + 1u32, i + 2u32, i))
    p = a64_emit_u32(buf, p, a64_cset(true, i, i))
    p = a64_emit_u32(buf, p, a64_cset(false, i + 1u32, i))
    i = i + 1u32
  }

  // 6. Casts
  p = a64_emit_u32(buf, p, a64_sbfm(true, 0u32, 1u32, 0u32, 7u32))
  p = a64_emit_u32(buf, p, a64_sbfm(false, 2u32, 3u32, 0u32, 15u32))
  p = a64_emit_u32(buf, p, a64_ubfm(true, 4u32, 5u32, 0u32, 7u32))
  p = a64_emit_u32(buf, p, a64_ubfm(false, 6u32, 7u32, 0u32, 15u32))
  p = a64_emit_u32(buf, p, a64_sxtb(true, 0u32, 1u32))
  p = a64_emit_u32(buf, p, a64_sxtb(false, 2u32, 3u32))
  p = a64_emit_u32(buf, p, a64_sxth(true, 4u32, 5u32))
  p = a64_emit_u32(buf, p, a64_sxth(false, 6u32, 7u32))
  p = a64_emit_u32(buf, p, a64_sxtw(8u32, 9u32))
  p = a64_emit_u32(buf, p, a64_uxtb(10u32, 11u32))
  p = a64_emit_u32(buf, p, a64_uxth(12u32, 13u32))
  p = a64_emit_u32(buf, p, a64_uxtw(14u32, 15u32))

  // 7. Memory & stack frame slots (incl. >256B scratch fallback)
  p = a64_emit_u32(buf, p, a64_str_x_uoff(0u32, A64_SP, 0u32))
  p = a64_emit_u32(buf, p, a64_str_x_uoff(1u32, A64_SP, 64u32))
  p = a64_emit_u32(buf, p, a64_ldr_x_uoff(2u32, A64_SP, 64u32))
  p = a64_emit_u32(buf, p, a64_str_w_uoff(3u32, A64_SP, 12u32))
  p = a64_emit_u32(buf, p, a64_ldr_w_uoff(4u32, A64_SP, 12u32))
  p = a64_emit_u32(buf, p, a64_strh_uoff(5u32, A64_SP, 6u32))
  p = a64_emit_u32(buf, p, a64_ldrh_uoff(6u32, A64_SP, 6u32))
  p = a64_emit_u32(buf, p, a64_strb_uoff(7u32, A64_SP, 3u32))
  p = a64_emit_u32(buf, p, a64_ldrb_uoff(8u32, A64_SP, 3u32))
  p = a64_emit_u32(buf, p, a64_stur_x(0u32, A64_FP, -8i32))
  p = a64_emit_u32(buf, p, a64_ldur_x(1u32, A64_FP, -16i32))
  p = a64_emit_u32(buf, p, a64_stur_w(2u32, A64_FP, -24i32))
  p = a64_emit_u32(buf, p, a64_ldur_w(3u32, A64_FP, -32i32))
  p = a64_emit_u32(buf, p, a64_stp_pre(A64_FP, A64_LR, A64_SP, -16i32))
  p = a64_emit_u32(buf, p, a64_ldp_post(A64_FP, A64_LR, A64_SP, 16i32))
  p = a64_emit_u32(buf, p, a64_stp_off(19u32, 20u32, A64_SP, 32i32))
  p = a64_emit_u32(buf, p, a64_ldp_off(19u32, 20u32, A64_SP, 32i32))

  // Slot helpers (small <= 256B and large > 256B)
  p = a64_emit_store_slot(buf, p, 0u32, a64_slot_offset(0u32))
  p = a64_emit_load_slot(buf, p, 1u32, a64_slot_offset(0u32))
  p = a64_emit_store_slot(buf, p, 2u32, a64_slot_offset(35u32))
  p = a64_emit_load_slot(buf, p, 3u32, a64_slot_offset(35u32))
  p = a64_emit_store_slot(buf, p, 4u32, 4096u32)
  p = a64_emit_load_slot(buf, p, 5u32, 4096u32)

  // 8. Prologue & epilogue (small 64B and large 1024B)
  p = a64_emit_prologue(buf, p, a64_frame_size_for_slots(6u32))
  p = a64_emit_epilogue(buf, p, a64_frame_size_for_slots(6u32))
  p = a64_emit_prologue(buf, p, 1024u32)
  p = a64_emit_epilogue(buf, p, 1024u32)
  p = a64_emit_prologue(buf, p, 8192u32)
  p = a64_emit_epilogue(buf, p, 8192u32)
  p = a64_emit_prologue(buf, p, 131072u32)
  p = a64_emit_epilogue(buf, p, 131072u32)

  // 9. Branches, calls, far branches, patch_branch
  p = a64_emit_u32(buf, p, a64_nop())
  p = a64_emit_u32(buf, p, a64_b(4i32))
  p = a64_emit_u32(buf, p, a64_b(-16i32))
  p = a64_emit_u32(buf, p, a64_b(2097152i32))       // +2 MB far branch
  p = a64_emit_u32(buf, p, a64_b(-2097152i32))      // -2 MB far branch
  p = a64_emit_u32(buf, p, a64_b(67108864i32))      // +64 MB far branch
  p = a64_emit_u32(buf, p, a64_bl(16i32))
  p = a64_emit_u32(buf, p, a64_bl(16777216i32))     // +16 MB far call
  p = a64_emit_u32(buf, p, a64_bl(-16777216i32))    // -16 MB far call
  p = a64_emit_u32(buf, p, a64_bl(-67108864i32))    // -64 MB far call
  i = 0u32
  while i <= 14u32 {
    p = a64_emit_u32(buf, p, a64_b_cond(i, 8i32 + (i as i32) * 4i32))
    i = i + 1u32
  }
  p = a64_emit_u32(buf, p, a64_cbz(true, 0u32, 32i32))
  p = a64_emit_u32(buf, p, a64_cbz(false, 1u32, -32i32))
  p = a64_emit_u32(buf, p, a64_cbnz(true, 2u32, 128i32))
  p = a64_emit_u32(buf, p, a64_cbnz(false, 3u32, -128i32))
  p = a64_emit_u32(buf, p, a64_br(16u32))
  p = a64_emit_u32(buf, p, a64_blr(17u32))
  p = a64_emit_u32(buf, p, a64_ret(A64_LR))

  // Forward & backward patch_branch check
  let fix_b = p
  p = a64_emit_u32(buf, p, a64_nop())
  let fix_c = p
  p = a64_emit_u32(buf, p, a64_nop())
  let fix_z = p
  p = a64_emit_u32(buf, p, a64_nop())
  let fix_nz = p
  p = a64_emit_u32(buf, p, a64_nop())
  let target = p
  p = a64_emit_u32(buf, p, a64_nop())
  let _ = a64_patch_branch(buf, fix_b, target, A64_FIX_B26, 0u32, true)
  let _ = a64_patch_branch(buf, fix_c, target, A64_FIX_BCOND19, A64_EQ, true)
  let _ = a64_patch_branch(buf, fix_z, target, A64_FIX_CBZ19, 0u32, true)
  let _ = a64_patch_branch(buf, fix_nz, target, A64_FIX_CBNZ19, 1u32, false)

  // 10. >8 inputs (AAPCS64 args 0..13)
  i = 0u32
  while i < 14u32 {
    let dst = if i < 8u32 { a64_arg_reg(i) } else { 19u32 + (i - 8u32) }
    p = a64_emit_load_arg(buf, p, i, dst)
    p = a64_emit_store_out_arg(buf, p, i, dst)
    i = i + 1u32
  }

  p
}

fn main() -> i32 {
  let mut buf: [u8; 4096] = [0u8; 4096]
  let nbytes = emit_all(&mut buf)
  if nbytes < 1200usize {
    return 1
  }
  unsafe {
    let _ = write(1, &buf[0] as *u8, nbytes)
  }
  0
}
