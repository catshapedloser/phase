// tests/std_core_write_arm64_places_test.ph
// Self-contained test for std/core/write_arm64_places.ph (0 unsafe, 0 extern "C", 0 raw ptrs).

use std::core::write_arm64::a64_read_u32;
use std::core::write_arm64_places::{
  place_elem_size,
  place_align_up,
  place_struct_add_field,
  a64_emit_sp_addr,
  a64_emit_load_typed,
  a64_emit_store_typed,
  a64_emit_bounds_check_trap,
  a64_emit_elem_addr
};

fn fail(msg: str) -> i32 {
  eprintln("{msg}")
  1i32
}

fn main() -> i32 {
  if place_elem_size(true, false, false) != 1u32 { return fail("u8 size") }
  if place_elem_size(false, true, false) != 2u32 { return fail("u16 size") }
  if place_elem_size(false, false, true) != 4u32 { return fail("u32 size") }
  if place_elem_size(false, false, false) != 8u32 { return fail("u64 size") }
  if place_align_up(1u32, 8u32) != 8u32 { return fail("align 1->8") }
  if place_align_up(16u32, 8u32) != 16u32 { return fail("align 16->16") }

  region r {
    let mut s_sz = alloc<u32>(4usize) in r
    let mut f_st = alloc<i32>(8usize) in r
    let mut f_no = alloc<usize>(8usize) in r
    let mut f_nl = alloc<usize>(8usize) in r
    let mut f_off = alloc<u32>(8usize) in r
    let mut f_sz = alloc<u32>(8usize) in r
    let mut nf = alloc<usize>(1usize) in r
    s_sz[0usize] = 0u32
    nf[0usize] = 0usize

    // struct S { a: u8, b: u64, c: i32 } -> offsets 0, 8, 16; size 20
    if place_struct_add_field(0usize, 0usize, 1usize, 1u32, s_sz, f_st, f_no, f_nl, f_off, f_sz, nf) != 0i64 { return fail("field a off") }
    if place_struct_add_field(0usize, 1usize, 1usize, 8u32, s_sz, f_st, f_no, f_nl, f_off, f_sz, nf) != 8i64 { return fail("field b off") }
    if place_struct_add_field(0usize, 2usize, 1usize, 4u32, s_sz, f_st, f_no, f_nl, f_off, f_sz, nf) != 16i64 { return fail("field c off") }
    if s_sz[0usize] != 20u32 { return fail("struct size") }

    // Emit instruction sequences and verify encodings
    let mut code = alloc<u8>(256usize) in r
    let mut p: usize = 0usize
    let p_sp0: usize = p
    p = a64_emit_sp_addr(code, p, 0u32, 32u32)
    if p != p_sp0 + 4usize { return fail("sp_addr small len") }

    let p_sp1: usize = p
    p = a64_emit_sp_addr(code, p, 0u32, 8192u32)
    if p <= p_sp1 + 4usize { return fail("sp_addr large len") }

    let p_ld: usize = p
    p = a64_emit_load_typed(code, p, 0u32, 1u32, 8u32, 8u32, true)
    if p != p_ld + 4usize { return fail("load x len") }

    let p_st: usize = p
    p = a64_emit_store_typed(code, p, 0u32, 1u32, 0u32, 1u32)
    if p != p_st + 4usize { return fail("store b len") }

    let p_bc: usize = p
    p = a64_emit_bounds_check_trap(code, p, 2u32, 3u32)
    if p != p_bc + 12usize { return fail("bounds check len") }
    if a64_read_u32(code, p_bc + 8usize) != 0xD4200020u32 { return fail("bounds trap BRK #1") }

    let p_ea: usize = p
    p = a64_emit_elem_addr(code, p, 0u32, 1u32, 2u32, 8u32)
    if p <= p_ea + 4usize { return fail("elem_addr scaled len") }

    println("STD_CORE_WRITE_ARM64_PLACES_TEST_PASS insns_bytes={p}")
    0i32
  }
}
