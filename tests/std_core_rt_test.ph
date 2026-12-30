// tests/std_core_rt_test.ph:
// Comprehensive pure safe Phase proof suite for std/core/rt.ph (Step 2b).
// Exercises all 47/47 replaced runtime/phase_rt.c symbols and freestanding core helpers:
//   1. Checked integer math & alignment extrema (i64::MIN, u64::MAX, usize::MAX, pow2)
//   2. Byte memory helpers (zero, fill, copy, overlapping memmove, eq, cmp, chr, rchr, OOB)
//   3. Exact IEEE-754 f64 %.15g formatting (Dragon4 parity vs C printf("%.15g")) + hex fmt
//   4. Strict fail-closed integer parsing (i64::MIN, u64::MAX, overflow, malformed, radix)
//   5. Strict RFC-3629 UTF-8 validation & decoding (valid 1..4B, overlong, surrogates, >U+10FFFF)
//   6. Explicit stateful SplitMix64 PRNG (phase_prng_tls_seed/u64 parity + default seed)
//   7. Slab registry & unmap hook tag (phase_rt_find_slab, phase_rt_set_slab_unmap_hook)
//   8. CLI arg table (phase_rt_init_args, phase_cli_arg_count, phase_cli_arg_bytes)
//   9. Aligned alloc/free (phase_aligned_alloc, phase_aligned_free) & Region bump marks
//  10. Parallel chunk partitioning, 4-way unrolled f64/f32/i64 sums, path/PPM/CRLF/FNV-1a
//  11. File I/O & PPM P6 write/read/append/size/read_u8_at
//  12. POSIX fd byte/bytes/line readers
//  13. Monotonic clock & hardware topology
//  14. Multi-core Apple GCD rt_par_for & rt_par_for_raw ([43])
//  15. Multi-core Apple GCD rt_par_for_ranges ([44])
//  16. Multi-core Apple GCD rt_par_reduce_{f64,f32,i64} + top-level fn callbacks ([45..47])
//  17. Multi-core Apple GCD rt_par_sum_{f64,f32,i64} & exported C-ABI phase_par_sum_{f64,f32,i64} ([28..30])

use std::core::rt;

extern "C" {
  fn open(path: *u8, oflag: i32) -> i32;
  fn close(fd: i32) -> i32;
  fn unlink(path: *u8) -> i32;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  fn pthread_self() -> usize;
}

fn c_path_of(s: str) -> tensor<u8>[0] {
  let mut out = tensor<u8>[s.len + 1](0)
  for i in 0..s.len {
    out[i] = str_byte(s, i)
  }
  out[s.len] = 0
  out
}

fn remove_if_exists(s: str) {
  let cp = c_path_of(s)
  let _ = unlink(&cp[0] as *u8)
}

fn bytes_eq_str(buf: &[u8], len: usize, want: str) -> bool {
  if len != want.len || len > buf.len {
    return false
  }
  for i in 0..len {
    if buf[i] != str_byte(want, i) {
      return false
    }
  }
  true
}

fn check_f64_bits(bits: u64, want: str) -> bool {
  let mut buf: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let n = rt_fmt_f64(&mut buf, 0, bitcast_u64_f64(bits))
  bytes_eq_str(&buf, n, want)
}

fn str_to_tensor(s: str) -> tensor<u8>[0] {
  let mut t = tensor<u8>[s.len](0)
  for i in 0..s.len {
    t[i] = str_byte(s, i)
  }
  t
}

// ============================================================================
// Test 1: Checked integer math & alignment extrema
// ============================================================================

#test
pub fn test_rt_checked_math_and_align() -> i32 {
  if is_pow2_usize(0) || !is_pow2_usize(1) || !is_pow2_usize(128) || is_pow2_usize(3) || is_pow2_usize(129) {
    return 101
  }
  let a1 = checked_add_usize(RT_USIZE_MAX, 1)
  if a1.ok { return 102 }
  let a2 = checked_add_usize(RT_USIZE_MAX - 5, 5)
  if !a2.ok || a2.val != RT_USIZE_MAX { return 103 }
  if checked_sub_usize(0, 1).ok { return 104 }
  if checked_mul_usize(RT_USIZE_MAX, 2).ok { return 105 }
  if checked_div_usize(10, 0).ok || checked_rem_usize(10, 0).ok { return 106 }
  if checked_shl_usize(1, 64u32).ok || checked_shr_usize(1, 64u32).ok { return 107 }
  if checked_align_up_usize(1, 3).ok { return 108 }
  if checked_align_up_usize(RT_USIZE_MAX, 16).ok { return 109 }
  let al = checked_align_up_usize(129, 128)
  if !al.ok || al.val != 256 { return 110 }
  if saturating_add_usize(RT_USIZE_MAX, 42) != RT_USIZE_MAX { return 111 }
  if saturating_sub_usize(3, 10) != 0 { return 112 }

  // i64::MIN / i64::MAX edge cases
  if checked_neg_i64(RT_I64_MIN).ok { return 113 }
  let neg1 = checked_neg_i64(RT_I64_MAX)
  if !neg1.ok || neg1.val != -9223372036854775807 { return 114 }
  if checked_add_i64(RT_I64_MAX, 1).ok { return 115 }
  if checked_add_i64(RT_I64_MIN, -1).ok { return 116 }
  if checked_sub_i64(RT_I64_MIN, 1).ok { return 117 }
  if checked_sub_i64(RT_I64_MAX, -1).ok { return 118 }
  if checked_mul_i64(RT_I64_MIN, -1).ok || checked_mul_i64(-1, RT_I64_MIN).ok { return 119 }
  if checked_div_i64(RT_I64_MIN, -1).ok || checked_rem_i64(RT_I64_MIN, -1).ok { return 120 }
  if checked_div_i64(1, 0).ok || checked_rem_i64(1, 0).ok { return 121 }
  let m0 = checked_mul_i64(RT_I64_MIN, 0)
  if !m0.ok || m0.val != 0 { return 122 }
  0
}

// ============================================================================
// Test 2: Byte memory helpers (overlap, 0-len, OOB fail-closed)
// ============================================================================

#test
pub fn test_rt_byte_memory_helpers() -> i32 {
  let mut buf: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
  // Overlapping forward & backward memmove
  if !rt_memmove(&mut buf, 2, 0, 6) { return 201 }
  // buf[2..8] should now be [0, 1, 2, 3, 4, 5]
  if buf[2] != 0 || buf[3] != 1 || buf[7] != 5 || buf[8] != 8 { return 202 }
  if !rt_memmove(&mut buf, 0, 2, 6) { return 203 }
  if buf[0] != 0 || buf[5] != 5 { return 204 }
  // 0-len and OOB checks
  if !rt_memmove(&mut buf, 16, 16, 0) { return 205 }
  if rt_memmove(&mut buf, 15, 0, 2) { return 206 }
  if rt_memmove(&mut buf, RT_USIZE_MAX, 0, 1) { return 207 }

  if !rt_memset_range(&mut buf, 4, 4, 0xaa) { return 208 }
  if buf[3] != 3 || buf[4] != 0xaa || buf[7] != 0xaa || buf[8] != 8 { return 209 }
  if rt_memset_range(&mut buf, 14, 4, 0xff) { return 210 }
  if !rt_memzero_range(&mut buf, 4, 2) { return 211 }
  if buf[4] != 0 || buf[5] != 0 || buf[6] != 0xaa { return 212 }

  if rt_memchr(&buf, 0xaa) != 6 { return 213 }
  if rt_memrchr(&buf, 0xaa) != 7 { return 214 }
  if rt_memchr_range(&buf, 4, 4, 0xaa) != 2 { return 215 }
  if rt_memchr_range(&buf, 14, 5, 0xaa) != -2 { return 216 }

  let a: [u8; 4] = [1, 2, 3, 4]
  let b: [u8; 4] = [1, 2, 3, 5]
  if rt_memeq(&a, &b) || !rt_memeq_len(&a, &b, 3) || rt_memeq_len(&a, &b, 5) { return 217 }
  if rt_memcmp(&a, &b) != -1 || rt_memcmp(&b, &a) != 1 || rt_memcmp(&a, &a) != 0 { return 218 }
  if rt_memcmp_range(&a, 0, &b, 0, 3) != 0 || rt_memcmp_range(&a, 0, &b, 0, 5) != -2 { return 219 }
  0
}

// ============================================================================
// Test 3: Exact IEEE-754 f64 %.15g formatting (replaces phase_print_f64) + hex
// ============================================================================

#test
pub fn test_rt_fmt_f64_and_hex() -> i32 {
  if !check_f64_bits(0x0000000000000000u64, "0") { return 301 }
  if !check_f64_bits(0x8000000000000000u64, "-0") { return 302 }
  if !check_f64_bits(0x7ff8000000000000u64, "nan") { return 303 }
  if !check_f64_bits(0x7ff0000000000000u64, "inf") { return 304 }
  if !check_f64_bits(0xfff0000000000000u64, "-inf") { return 305 }
  if !check_f64_bits(0x3ff0000000000000u64, "1") { return 306 }
  if !check_f64_bits(0xbff0000000000000u64, "-1") { return 307 }
  if !check_f64_bits(0x4045400000000000u64, "42.5") { return 308 }
  if !check_f64_bits(0xbfd0000000000000u64, "-0.25") { return 309 }
  if !check_f64_bits(0x3f1a36e2eb1c432du64, "0.0001") { return 310 }
  if !check_f64_bits(0x3ee4f8b588e368f1u64, "1e-05") { return 311 }
  if !check_f64_bits(0x42d6bcc41e900000u64, "100000000000000") { return 312 }
  if !check_f64_bits(0x430c6bf526340000u64, "1e+15") { return 313 }
  if !check_f64_bits(0x400921fb54442d18u64, "3.14159265358979") { return 314 }
  if !check_f64_bits(0x3fb999999999999au64, "0.1") { return 315 }
  if !check_f64_bits(0x3fd3333333333333u64, "0.3") { return 316 }
  if !check_f64_bits(0x3fd5555555555555u64, "0.333333333333333") { return 317 }
  // Subnormal and DBL_MAX extrema
  if !check_f64_bits(0x0000000000000001u64, "4.94065645841247e-324") { return 318 }
  if !check_f64_bits(0x000fffffffffffffu64, "2.2250738585072e-308") { return 319 }
  if !check_f64_bits(0x0010000000000000u64, "2.2250738585072e-308") { return 320 }
  if !check_f64_bits(0x7fefffffffffffffu64, "1.79769313486232e+308") { return 321 }
  // Carry-induced fixed/scientific boundary crossings
  if !check_f64_bits(0x430c6bf52633ffffu64, "1e+15") { return 322 }
  if !check_f64_bits(0x3f1a36e2eb1c432bu64, "0.0001") { return 323 }

  // Buffer truncation safety (never panics or overruns)
  let mut tiny: [u8; 4] = [0, 0, 0, 0]
  let tn = rt_fmt_f64_lim(&mut tiny, 0, 3, 3.141592653589793)
  if tn != 3 || !bytes_eq_str(&tiny, 3, "3.1") { return 324 }
  let mut empty = tensor<u8>[0](0)
  if rt_fmt_f64(empty.as_flat_mut(), 0, 123.456) != 0 { return 325 }

  // Hex & i64::MIN formatting
  let mut hbuf: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let hn0 = rt_fmt_hex_u64(&mut hbuf, 0, 0u64)
  if !bytes_eq_str(&hbuf, hn0, "0") { return 326 }
  let hn1 = rt_fmt_hex_u64(&mut hbuf, 0, 0xdeadbeefu64)
  if !bytes_eq_str(&hbuf, hn1, "deadbeef") { return 327 }
  let hn2 = rt_fmt_hex_u64_padded(&mut hbuf, 0, 0x1abu64, 8)
  if !bytes_eq_str(&hbuf, hn2, "000001ab") { return 328 }
  let in_min = rt_fmt_i64(&mut hbuf, 0, RT_I64_MIN)
  if !bytes_eq_str(&hbuf, in_min, "-9223372036854775808") { return 329 }
  0
}

// ============================================================================
// Test 4: Strict fail-closed integer parsing (i64::MIN, u64::MAX, malformed)
// ============================================================================

#test
pub fn test_rt_parse_integers() -> i32 {
  let s_min = str_to_tensor("-9223372036854775808")
  let p_min = rt_parse_i64(s_min.as_flat())
  if !p_min.ok || p_min.val != RT_I64_MIN || p_min.consumed != 20 { return 401 }

  let s_max = str_to_tensor("+9223372036854775807")
  let p_max = rt_parse_i64(s_max.as_flat())
  if !p_max.ok || p_max.val != RT_I64_MAX { return 402 }

  let s_umax = str_to_tensor("18446744073709551615")
  let p_umax = rt_parse_u64(s_umax.as_flat())
  if !p_umax.ok || p_umax.val != RT_U64_MAX { return 403 }

  let s_hex = str_to_tensor("deadBEEF")
  let p_hex = rt_parse_u64_base(s_hex.as_flat(), 16u32)
  if !p_hex.ok || p_hex.val != 0xdeadbeefu64 { return 404 }

  let s_bin = str_to_tensor("-101010")
  let p_bin = rt_parse_i64_base(s_bin.as_flat(), 2u32)
  if !p_bin.ok || p_bin.val != -42 { return 405 }

  let s_b36 = str_to_tensor("zz")
  let p_b36 = rt_parse_u64_base(s_b36.as_flat(), 36u32)
  if !p_b36.ok || p_b36.val != 1295u64 { return 406 }

  // Fail-closed overflows & malformed inputs
  let bad1 = str_to_tensor("9223372036854775808")
  if rt_parse_i64(bad1.as_flat()).ok { return 407 }
  let bad2 = str_to_tensor("-9223372036854775809")
  if rt_parse_i64(bad2.as_flat()).ok { return 408 }
  let bad3 = str_to_tensor("18446744073709551616")
  if rt_parse_u64(bad3.as_flat()).ok { return 409 }
  let bad4 = str_to_tensor("-1")
  if rt_parse_u64(bad4.as_flat()).ok { return 410 }
  let bad5 = str_to_tensor("")
  if rt_parse_i64(bad5.as_flat()).ok || rt_parse_u64(bad5.as_flat()).ok { return 411 }
  let bad6 = str_to_tensor("-")
  if rt_parse_i64(bad6.as_flat()).ok { return 412 }
  let bad7 = str_to_tensor("+")
  if rt_parse_i64(bad7.as_flat()).ok || rt_parse_u64(bad7.as_flat()).ok { return 413 }
  let bad8 = str_to_tensor("12x")
  if rt_parse_i64(bad8.as_flat()).ok || rt_parse_u64(bad8.as_flat()).ok { return 414 }
  let bad9 = str_to_tensor(" 12")
  if rt_parse_i64(bad9.as_flat()).ok { return 415 }
  let ok_ten = str_to_tensor("10")
  if rt_parse_i64_base(ok_ten.as_flat(), 1u32).ok || rt_parse_i64_base(ok_ten.as_flat(), 37u32).ok {
    return 416
  }
  let s_nzero = str_to_tensor("-0")
  let p_nzero = rt_parse_i64(s_nzero.as_flat())
  if !p_nzero.ok || p_nzero.val != 0 || rt_parse_u64(s_nzero.as_flat()).ok { return 417 }
  let s_lzero = str_to_tensor("-0000000000009223372036854775808")
  let p_lzero = rt_parse_i64(s_lzero.as_flat())
  if !p_lzero.ok || p_lzero.val != RT_I64_MIN { return 418 }
  0
}

// ============================================================================
// Test 5: Strict RFC-3629 UTF-8 validation & decoding
// ============================================================================

#test
pub fn test_rt_utf8_strict() -> i32 {
  // Empty string
  let empty = tensor<u8>[0](0)
  if !rt_utf8_validate(empty.as_flat()) || rt_utf8_char_count(empty.as_flat()) != 0 { return 501 }
  if rt_utf8_decode_one(empty.as_flat(), 0).ok { return 502 }

  // Mixed 1B ('A'), 2B (U+00E9), 3B (U+20AC), 4B (U+1F600)
  let valid: [u8; 10] = [0x41, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80]
  if !rt_utf8_validate(&valid) || rt_utf8_char_count(&valid) != 4 { return 503 }
  let d0 = rt_utf8_decode_one(&valid, 0)
  let d1 = rt_utf8_decode_one(&valid, 1)
  let d2 = rt_utf8_decode_one(&valid, 3)
  let d3 = rt_utf8_decode_one(&valid, 6)
  if !d0.ok || d0.cp != 0x41u32 || d0.len != 1 { return 504 }
  if !d1.ok || d1.cp != 0x00e9u32 || d1.len != 2 { return 505 }
  if !d2.ok || d2.cp != 0x20acu32 || d2.len != 3 { return 506 }
  if !d3.ok || d3.cp != 0x1f600u32 || d3.len != 4 { return 507 }

  // Boundary valid codepoints: U+D7FF, U+E000, U+10FFFF
  let bounds: [u8; 10] = [0xed, 0x9f, 0xbf, 0xee, 0x80, 0x80, 0xf4, 0x8f, 0xbf, 0xbf]
  if !rt_utf8_validate(&bounds) || rt_utf8_char_count(&bounds) != 3 { return 508 }

  // Malformed: stray continuation, 2B/3B/4B overlong, surrogates, >U+10FFFF, truncated
  let stray: [u8; 1] = [0x80]
  let ov2: [u8; 2] = [0xc0, 0x80]
  let ov2b: [u8; 2] = [0xc1, 0xbf]
  let ov3: [u8; 3] = [0xe0, 0x80, 0x80]
  let ov3b: [u8; 3] = [0xe0, 0x9f, 0xbf]
  let sur_lo: [u8; 3] = [0xed, 0xa0, 0x80]
  let sur_hi: [u8; 3] = [0xed, 0xbf, 0xbf]
  let ov4: [u8; 4] = [0xf0, 0x80, 0x80, 0x80]
  let hi4: [u8; 4] = [0xf4, 0x90, 0x80, 0x80]
  let hi5: [u8; 4] = [0xf5, 0x80, 0x80, 0x80]
  let trunc2: [u8; 1] = [0xc3]
  let trunc3: [u8; 2] = [0xe2, 0x82]
  let trunc4: [u8; 3] = [0xf0, 0x9f, 0x98]
  let bad_cont: [u8; 2] = [0xc3, 0x41]

  if rt_utf8_validate(&stray) || rt_utf8_char_count(&stray) != -1 { return 509 }
  if rt_utf8_validate(&ov2) || rt_utf8_validate(&ov2b) { return 510 }
  if rt_utf8_validate(&ov3) || rt_utf8_validate(&ov3b) { return 511 }
  if rt_utf8_validate(&sur_lo) || rt_utf8_validate(&sur_hi) { return 512 }
  if rt_utf8_validate(&ov4) || rt_utf8_validate(&hi4) || rt_utf8_validate(&hi5) { return 513 }
  if rt_utf8_validate(&trunc2) || rt_utf8_validate(&trunc3) || rt_utf8_validate(&trunc4) { return 514 }
  if rt_utf8_validate(&bad_cont) { return 515 }
  0
}

// ============================================================================
// Test 6: Explicit PRNG (replaces phase_prng_tls_seed, phase_prng_tls_u64)
// ============================================================================

#test
pub fn test_rt_prng_parity() -> i32 {
  let mut rng = rt_prng_new()
  if rng.state != RT_PRNG_DEFAULT_SEED { return 601 }
  let mut raw_state = RT_PRNG_DEFAULT_SEED
  for i in 0..32 {
    let a = rt_prng_next_u64(&mut rng)
    let b = rt_splitmix64_next(&mut raw_state)
    if a != b { return 602 }
  }
  // Re-seeding reproduces exact deterministic sequence
  rt_prng_seed(&mut rng, 123456789u64)
  let first = rt_prng_next_u64(&mut rng)
  let second = rt_prng_next_u64(&mut rng)
  rt_prng_seed(&mut rng, 123456789u64)
  if rt_prng_next_u64(&mut rng) != first || rt_prng_next_u64(&mut rng) != second { return 603 }

  for i in 0..100 {
    let f = rt_prng_next_f64(&mut rng)
    if f < 0.0 || f >= 1.0 { return 604 }
    let g = rt_prng_f64(42u64, i as u64)
    if g < 0.0 || g >= 1.0 { return 605 }
  }
  if rt_hw_cacheline_bytes() != 128 { return 606 }
  0
}

// ============================================================================
// Test 7: Slab registry & unmap hook (phase_rt_find_slab, phase_rt_set_slab_unmap_hook)
// ============================================================================

#test
pub fn test_rt_slab_registry() -> i32 {
  let mut reg = rt_slab_registry_new()
  rt_slab_set_unmap_hook_id(&mut reg, 77u64)

  // Fail-closed invalid registrations
  if rt_slab_register(&mut reg, 0, 4096) != 0u64 { return 701 }
  if rt_slab_register(&mut reg, 4096, 0) != 0u64 { return 702 }
  if rt_slab_register(&mut reg, RT_USIZE_MAX - 10, 32) != 0u64 { return 703 }

  let g1 = rt_slab_register(&mut reg, 0x10000, 4096)
  let g2 = rt_slab_register(&mut reg, 0x20000, 8192)
  let g3 = rt_slab_register(&mut reg, 0x40000, 16384)
  if g1 != 1u64 || g2 != 2u64 || g3 != 3u64 || reg.count != 3 { return 704 }

  // Interior and exact-boundary lookup
  let f1 = rt_find_slab(&reg, 0x10000, 4096)
  if !f1.found || f1.base != 0x10000 || f1.total != 4096 || f1.gen != 1u64 { return 705 }
  let f2 = rt_find_slab(&reg, 0x20100, 128)
  if !f2.found || f2.base != 0x20000 || f2.gen != 2u64 { return 706 }

  // Past-end, zero-len, null addr, and overflow misses
  if rt_find_slab(&reg, 0x10000, 4097).found { return 707 }
  if rt_find_slab(&reg, 0x10000, 0).found { return 708 }
  if rt_find_slab(&reg, 0, 16).found { return 709 }
  if rt_find_slab(&reg, RT_USIZE_MAX - 4, 16).found { return 710 }

  // Unregister middle element (swap-remove) preserves remaining entries & carries hook_id
  let ev = rt_slab_unregister(&mut reg, 0x20000)
  if !ev.found || ev.base != 0x20000 || ev.total != 8192 || ev.gen != 2u64 || ev.hook_id != 77u64 {
    return 711
  }
  if reg.count != 2 || rt_find_slab(&reg, 0x20000, 16).found { return 712 }
  let f3 = rt_find_slab(&reg, 0x40000, 16384)
  if !f3.found || f3.gen != 3u64 { return 713 }
  if rt_slab_unregister(&mut reg, 0x20000).found { return 714 }

  // Capacity full: fill remaining slots up to 512, then 513th fails closed (returns 0)
  for k in 0..510 {
    let base_k = 0x100000 + k * 4096
    if rt_slab_register(&mut reg, base_k, 4096) == 0u64 { return 715 }
  }
  if reg.count != RT_MAX_TRACKED_SLABS { return 716 }
  if rt_slab_register(&mut reg, 0x9000000, 4096) != 0u64 { return 717 }
  0
}

// ============================================================================
// Test 8: CLI arg table (phase_rt_init_args, phase_cli_arg_count, phase_cli_arg_bytes)
// ============================================================================

#test
pub fn test_rt_cli_args() -> i32 {
  let empty = tensor<u8>[0](0)
  let a0 = rt_cli_args_init_nul(empty.as_flat())
  if rt_cli_arg_count(&a0) != 0 { return 801 }
  let mut out: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  if rt_cli_arg_bytes(&a0, 0, &mut out) != -1 { return 802 }

  // "prog\0\0--flag\0hello" (includes empty middle arg and non-NUL-terminated final arg)
  let raw: [u8; 18] = [
    112, 114, 111, 103, 0,
    0,
    45, 45, 102, 108, 97, 103, 0,
    104, 101, 108, 108, 111,
  ]
  let args = rt_cli_args_init_nul(&raw)
  if rt_cli_arg_count(&args) != 4 { return 803 }
  if rt_cli_arg_len(&args, 0) != 4 || rt_cli_arg_len(&args, 1) != 0 || rt_cli_arg_len(&args, 2) != 6 || rt_cli_arg_len(&args, 3) != 5 {
    return 804
  }
  if rt_cli_arg_len(&args, 4) != -1 { return 805 }

  let n0 = rt_cli_arg_bytes(&args, 0, &mut out)
  if n0 != 4 || !bytes_eq_str(&out, 4, "prog") { return 806 }
  let n1 = rt_cli_arg_bytes(&args, 1, &mut out)
  if n1 != 0 { return 807 }
  // Truncation when out.len < slen
  let mut small: [u8; 3] = [0, 0, 0]
  let n2 = rt_cli_arg_bytes(&args, 2, &mut small)
  if n2 != 3 || !bytes_eq_str(&small, 3, "--f") { return 808 }
  let n3 = rt_cli_arg_bytes(&args, 3, &mut out)
  if n3 != 5 || !bytes_eq_str(&out, 5, "hello") { return 809 }
  if rt_cli_arg_bytes(&args, 4, &mut out) != -1 { return 810 }

  // Dynamic growth past initial 256B capacity
  let mut grow = rt_cli_args_new()
  let big = str_to_tensor("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
  for k in 0..8 {
    if !rt_cli_args_push(&mut grow, big.as_flat()) { return 811 }
  }
  if rt_cli_arg_count(&grow) != 8 || rt_cli_arg_len(&grow, 7) != 64 { return 812 }
  0
}

// ============================================================================
// Test 9: Aligned alloc/free & Region bump marks + trap formatting
// ============================================================================

#test
pub fn test_rt_aligned_alloc_and_region() -> i32 {
  // Invalid align & overflow fail-closed
  if rt_aligned_rounded_size(3, 64).ok { return 901 }
  if rt_aligned_rounded_size(128, RT_USIZE_MAX).ok { return 902 }
  if rt_aligned_alloc(5, 16).ok { return 903 }

  // Default align=0 -> 128, small align=1 -> word align 8, size=0 -> eff_align
  let r0 = rt_aligned_rounded_size(0, 0)
  if !r0.ok || r0.val != 128 { return 904 }
  let r1 = rt_aligned_rounded_size(1, 0)
  if !r1.ok || r1.val != 8 { return 905 }
  let r2 = rt_aligned_rounded_size(64, 13)
  if !r2.ok || r2.val != 64 { return 906 }

  let mut ab = rt_aligned_alloc(64, 100)
  if !ab.ok || ab.align != 64 || ab.req_size != 100 || ab.rounded_size != 128 || ab.data.len != 128 {
    return 907
  }
  ab.data[0] = 0x5a
  rt_aligned_free(&mut ab)
  if ab.ok || ab.data.len != 0 || ab.rounded_size != 0 { return 908 }

  // Region nested mark / rewind / zeroed / exit
  let mut reg = region_enter_cap(1024)
  if region_allocated_bytes(&reg) != 1024 { return 909 }
  let s0 = region_alloc(&mut reg, 0, 0)
  let s1 = region_alloc(&mut reg, 0, 0)
  if !s0.ok || !s1.ok || s0.offset == s1.offset { return 910 }
  let m = region_mark(&reg)
  let s2 = region_alloc_zeroed(&mut reg, 64, 128)
  if !s2.ok || !region_span_valid(&reg, s2) { return 911 }
  if !region_rewind(&mut reg, m) { return 912 }
  if region_used_bytes(&reg) != m.saved_offset { return 913 }
  if region_high_water_bytes(&reg) < s2.offset + 64 { return 914 }
  region_exit(&mut reg)
  if region_allocated_bytes(&reg) != 0 || region_alloc(&mut reg, 16, 16).ok { return 915 }

  // Trap formatting parity (including empty file/msg fallbacks)
  let mut tbuf: [u8; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let tn = rt_format_trap(&mut tbuf, "", "", 42u32)
  if !bytes_eq_str(&tbuf, tn, "phase runtime trap at (unknown):42: (null trap message)\n") {
    return 916
  }
  0
}

// ============================================================================
// Test 10: Parallel chunking, 4-way sums (f64/f32/i64), path/PPM/CRLF/FNV-1a
// ============================================================================

#test
pub fn test_rt_par_sums_and_core_helpers() -> i32 {
  // rt_par_resolve_nthreads
  let e_empty = tensor<u8>[0](0)
  let e_bad = str_to_tensor("notanumber")
  let e_zero = str_to_tensor("0")
  let e_neg = str_to_tensor("-4")
  let e_four = str_to_tensor("4")
  let e_huge = str_to_tensor("999")
  if rt_par_resolve_nthreads(0, e_empty.as_flat()) != 1 { return 1001 }
  if rt_par_resolve_nthreads(12, e_bad.as_flat()) != 12 { return 1002 }
  if rt_par_resolve_nthreads(12, e_zero.as_flat()) != 12 { return 1003 }
  if rt_par_resolve_nthreads(12, e_neg.as_flat()) != 12 { return 1004 }
  if rt_par_resolve_nthreads(12, e_four.as_flat()) != 4 { return 1005 }
  if rt_par_resolve_nthreads(12, e_huge.as_flat()) != RT_POOL_MAX_WORKERS { return 1006 }
  let e_ovf = str_to_tensor("18446744073709551616")
  if rt_par_resolve_nthreads(12, e_ovf.as_flat()) != 12 { return 1006 }

  // rt_par_default_chunks exact parity with phase_rt.c
  if rt_par_default_chunks(0, 1024, 16) != 0 { return 1007 }
  if rt_par_default_chunks(255, 1024, 16) != 1 { return 1008 }
  if rt_par_default_chunks(1000000, 1024, 16) != 64 { return 1009 }
  if rt_par_default_chunks(1000000, 1024, 4) != 16 { return 1010 }
  if rt_par_default_chunks(1024, 1024, 8) != 8 { return 1011 }

  // rt_par_chunk_range exact partition invariant (no gaps, no overlaps, balanced <= 1)
  if rt_par_chunk_range(100, 0, 0).ok || rt_par_chunk_range(100, 4, 4).ok { return 1012 }
  // total < chunks yields empty trailing ranges without underflow
  let cr_small = rt_par_chunk_range(3, 5, 4)
  if !cr_small.ok || cr_small.start != 3 || cr_small.end != 3 { return 1012 }
  let total_items: usize = 103
  let nchunks: usize = 7
  let mut prev_end: usize = 0
  let mut min_sz: usize = 1000
  let mut max_sz: usize = 0
  for c in 0..nchunks {
    let r = rt_par_chunk_range(total_items, nchunks, c)
    if !r.ok || r.start != prev_end || r.end < r.start { return 1013 }
    let sz = r.end - r.start
    if sz < min_sz { min_sz = sz }
    if sz > max_sz { max_sz = sz }
    prev_end = r.end
  }
  if prev_end != total_items || max_sz - min_sz > 1 { return 1014 }

  // 4-way unrolled + chunked sums (f64, f32, i64 including wrapping overflow)
  let empty_f64 = tensor<f64>[0](0.0)
  if rt_sum_f64(empty_f64.as_flat()) != 0.0 || rt_par_sum_f64_chunked(empty_f64.as_flat(), 8) != 0.0 {
    return 1015
  }
  let mut vf64 = tensor<f64>[9003](0.0)
  for i in 0..9003 {
    vf64[i] = ((i % 17) as f64) - 8.0
  }
  // Sum of 0..16 - 8 = 0 per 17-element period; 9003 = 529 * 17 + 10; sum(0..9 - 8) = 45 - 80 = -35.0
  if rt_sum_f64(vf64.as_flat()) != -35.0 { return 1016 }
  if rt_par_sum_f64_chunked(vf64.as_flat(), 8) != -35.0 { return 1017 }

  let mut vf32 = tensor<f32>[9003](0.0f32)
  for i in 0..9003 {
    vf32[i] = (((i % 17) as i32) - 8) as f32
  }
  if rt_sum_f32(vf32.as_flat()) != -35.0f32 { return 1018 }
  if rt_par_sum_f32_chunked(vf32.as_flat(), 8) != -35.0f32 { return 1019 }

  // Wrapping i64 sum (RT_I64_MAX + 1 + RT_I64_MIN == 0, no UB)
  let wrap_i64: [i64; 5] = [RT_I64_MAX, 1, RT_I64_MIN, 10, -10]
  if rt_sum_i64(&wrap_i64) != 0 { return 1020 }
  let mut vi64 = tensor<i64>[5001](0)
  for i in 0..5001 {
    vi64[i] = (i as i64) + 1
  }
  // 5001 * 5002 / 2 = 12507501
  if rt_sum_i64(vi64.as_flat()) != 12507501 || rt_par_sum_i64_chunked(vi64.as_flat(), 4) != 12507501 {
    return 1021
  }

  // Path validation & PPM P6 encoding
  let empty_p = tensor<u8>[0](0)
  let ok_p = str_to_tensor("out/img.ppm")
  let nul_p: [u8; 4] = [97, 0, 98, 99]
  let long_p = tensor<u8>[4096](65)
  if rt_validate_path(empty_p.as_flat()) != -1 { return 1022 }
  if rt_validate_path(long_p.as_flat()) != -1 { return 1023 }
  if rt_validate_path(&nul_p) != -5 { return 1024 }
  if rt_validate_path(ok_p.as_flat()) != 0 { return 1025 }

  if rt_ppm_validate(ok_p.as_flat(), 0, 2, 12) != -2 { return 1026 }
  if rt_ppm_validate(ok_p.as_flat(), RT_USIZE_MAX, 2, 12) != -3 { return 1027 }
  if rt_ppm_validate(ok_p.as_flat(), 2, 2, 11) != -4 { return 1028 }
  if rt_ppm_validate(&nul_p, 2, 2, 12) != -5 { return 1029 }
  if rt_ppm_validate(ok_p.as_flat(), 2, 2, 12) != 0 { return 1030 }

  let rgb: [u8; 6] = [10, 20, 30, 40, 50, 60]
  let mut ppm_out: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let ppm_n = rt_ppm_encode(&mut ppm_out, 2, 1, &rgb)
  // "P6\n2 1\n255\n" (11 bytes) + 6 bytes = 17
  if ppm_n != 17 || !bytes_eq_str(&ppm_out, 11, "P6\n2 1\n255\n") || ppm_out[11] != 10 || ppm_out[16] != 60 {
    return 1031
  }

  // CRLF line parser (matching phase_read_stdin_line)
  let lines_raw = str_to_tensor("alpha\r\nbeta_long_line\ngamma")
  let mut lbuf: [u8; 6] = [0, 0, 0, 0, 0, 0]
  let lr1 = rt_parse_line_crlf(lines_raw.as_flat(), 0, &mut lbuf)
  if lr1.status != 5 || !bytes_eq_str(&lbuf, 5, "alpha") { return 1032 }
  let lr2 = rt_parse_line_crlf(lines_raw.as_flat(), lr1.next_off, &mut lbuf)
  if lr2.status != 6 || !bytes_eq_str(&lbuf, 6, "beta_l") { return 1033 }
  let lr3 = rt_parse_line_crlf(lines_raw.as_flat(), lr2.next_off, &mut lbuf)
  if lr3.status != 5 || !bytes_eq_str(&lbuf, 5, "gamma") { return 1034 }
  let lr4 = rt_parse_line_crlf(lines_raw.as_flat(), lr3.next_off, &mut lbuf)
  if lr4.status != -1 { return 1035 }

  // FNV-1a 64-bit official test vectors
  let fnv_a = str_to_tensor("a")
  let fnv_fb = str_to_tensor("foobar")
  if rt_fnv1a_64(empty_p.as_flat()) != 0xcbf29ce484222325u64 { return 1036 }
  if rt_fnv1a_64(fnv_a.as_flat()) != 0xaf63dc4c8601ec8cu64 { return 1037 }
  if rt_fnv1a_64(fnv_fb.as_flat()) != 0x85944171f73967e8u64 { return 1038 }

  // POSIX PHASE_THREADS strtol parser edge cases
  let pe_ws = str_to_tensor("  \t4abc")
  let pe_plus = str_to_tensor("+12")
  let pe_huge = str_to_tensor("999999999999999999999999999")
  let pe_neg = str_to_tensor(" -4")
  let pe_zero = str_to_tensor(" 000")
  let pe_junk = str_to_tensor("  xyz")
  if rt_par_resolve_nthreads_posix(12, pe_ws.as_flat()) != 4 { return 1039 }
  if rt_par_resolve_nthreads_posix(12, pe_plus.as_flat()) != 12 { return 1040 }
  if rt_par_resolve_nthreads_posix(12, pe_huge.as_flat()) != RT_POOL_MAX_WORKERS { return 1041 }
  if rt_par_resolve_nthreads_posix(12, pe_neg.as_flat()) != 12 { return 1042 }
  if rt_par_resolve_nthreads_posix(12, pe_zero.as_flat()) != 12 { return 1043 }
  if rt_par_resolve_nthreads_posix(12, pe_junk.as_flat()) != 12 { return 1044 }
  0
}

// ============================================================================
// Test 11: Real File I/O & PPM P6 Round-Trip + Fail-Closed Errors ([34..39])
// ============================================================================

#test
pub fn test_rt_file_io_and_ppm() -> i32 {
  let p_bin_s = "/tmp/w453_rt_test_io.bin"
  let p_app_s = "/tmp/w453_rt_test_app.bin"
  let p_empty_s = "/tmp/w453_rt_test_empty.bin"
  let p_ppm_s = "/tmp/w453_rt_test.ppm"
  let p_miss_s = "/tmp/w453_rt_does_not_exist_99999.bin"
  let p_bad_dir_s = "/tmp/w453_no_such_dir_99999/f.bin"
  let p_dir_s = "/tmp"

  remove_if_exists(p_bin_s)
  remove_if_exists(p_app_s)
  remove_if_exists(p_empty_s)
  remove_if_exists(p_ppm_s)

  let p_bin = str_to_tensor(p_bin_s)
  let p_app = str_to_tensor(p_app_s)
  let p_empty = str_to_tensor(p_empty_s)
  let p_ppm = str_to_tensor(p_ppm_s)
  let p_miss = str_to_tensor(p_miss_s)
  let p_bad_dir = str_to_tensor(p_bad_dir_s)
  let p_dir = str_to_tensor(p_dir_s)

  // Write -> size -> read_u8_at -> read_bytes round-trip
  let payload = str_to_tensor("hello phase rt\n")
  let w0 = rt_write_bytes(p_bin.as_flat(), payload.as_flat())
  if w0 != 15 { return 1101 }
  if rt_file_size_bytes(p_bin.as_flat()) != 15 { return 1102 }
  if rt_file_read_u8_at(p_bin.as_flat(), 0) != ('h' as i64) { return 1103 }
  if rt_file_read_u8_at(p_bin.as_flat(), 6) != ('p' as i64) { return 1104 }
  if rt_file_read_u8_at(p_bin.as_flat(), 14) != ('\n' as i64) { return 1105 }
  if rt_file_read_u8_at(p_bin.as_flat(), 15) != -1 { return 1106 }
  if rt_file_read_u8_at(p_bin.as_flat(), -1) != -1 { return 1107 }

  let mut rbuf = tensor<u8>[32](0)
  let got = rt_read_bytes(p_bin.as_flat(), rbuf.as_flat_mut())
  if got != 15 || !bytes_eq_str(rbuf.as_flat(), 15, "hello phase rt\n") { return 1108 }

  // Partial read into smaller buffer
  let mut small = tensor<u8>[5](0)
  let sgot = rt_read_bytes(p_bin.as_flat(), small.as_flat_mut())
  if sgot != 5 || !bytes_eq_str(small.as_flat(), 5, "hello") { return 1109 }

  // Zero-length read buffer succeeds on regular file
  let mut zbuf = tensor<u8>[0](0)
  if rt_read_bytes(p_bin.as_flat(), zbuf.as_flat_mut()) != 0 { return 1110 }

  // Append partial length to existing file
  let extra = str_to_tensor("WORLD!")
  let aw = rt_append_bytes_len(p_bin.as_flat(), extra.as_flat(), 4)
  if aw != 4 { return 1111 }
  if rt_file_size_bytes(p_bin.as_flat()) != 19 { return 1112 }
  let got2 = rt_read_bytes(p_bin.as_flat(), rbuf.as_flat_mut())
  if got2 != 19 || !bytes_eq_str(rbuf.as_flat(), 19, "hello phase rt\nWORL") { return 1113 }

  // Append creates new file when missing
  let abc = str_to_tensor("abc")
  let aw2 = rt_append_bytes_len(p_app.as_flat(), abc.as_flat(), 3)
  if aw2 != 3 || rt_file_size_bytes(p_app.as_flat()) != 3 { return 1114 }
  let got_app = rt_read_bytes(p_app.as_flat(), rbuf.as_flat_mut())
  if got_app != 3 || !bytes_eq_str(rbuf.as_flat(), 3, "abc") { return 1115 }

  // Append fails closed when write_len > data.len
  if rt_append_bytes_len(p_bin.as_flat(), abc.as_flat(), 4) != RT_ERR_BOUNDS { return 1116 }

  // Empty file write/size/read/read_u8_at
  if rt_write_bytes(p_empty.as_flat(), zbuf.as_flat()) != 0 { return 1117 }
  if rt_file_size_bytes(p_empty.as_flat()) != 0 { return 1118 }
  if rt_read_bytes(p_empty.as_flat(), rbuf.as_flat_mut()) != 0 { return 1119 }
  if rt_file_read_u8_at(p_empty.as_flat(), 0) != -1 { return 1120 }

  // PPM write & exact byte verification (also tests rgb.len > width*height*3)
  let rgb_extra: [u8; 8] = [10, 20, 30, 40, 50, 60, 255, 255]
  if rt_write_ppm(p_ppm.as_flat(), 2, 1, &rgb_extra) != 0 { return 1121 }
  if rt_file_size_bytes(p_ppm.as_flat()) != 17 { return 1122 }
  let mut pbuf = tensor<u8>[32](0)
  let pgot = rt_read_bytes(p_ppm.as_flat(), pbuf.as_flat_mut())
  if pgot != 17 || !bytes_eq_str(pbuf.as_flat(), 11, "P6\n2 1\n255\n") { return 1123 }
  if pbuf[11] != 10 || pbuf[12] != 20 || pbuf[13] != 30 || pbuf[14] != 40 || pbuf[15] != 50 || pbuf[16] != 60 {
    return 1124
  }

  // Fail-closed: missing files, directories, missing parent dir, empty path, embedded NUL
  if rt_file_size_bytes(p_miss.as_flat()) != -1 { return 1125 }
  if rt_file_read_u8_at(p_miss.as_flat(), 0) != -1 { return 1126 }
  if rt_read_bytes(p_miss.as_flat(), rbuf.as_flat_mut()) != RT_ERR_OPEN { return 1127 }
  if rt_read_bytes(p_dir.as_flat(), rbuf.as_flat_mut()) != RT_ERR_OPEN { return 1128 }
  if rt_file_read_u8_at(p_dir.as_flat(), 0) != -1 { return 1129 }
  if rt_write_bytes(p_dir.as_flat(), abc.as_flat()) != RT_ERR_OPEN { return 1130 }
  if rt_append_bytes_len(p_dir.as_flat(), abc.as_flat(), 3) != RT_ERR_OPEN { return 1131 }
  if rt_write_bytes(p_bad_dir.as_flat(), abc.as_flat()) != RT_ERR_OPEN { return 1132 }
  if rt_append_bytes_len(p_bad_dir.as_flat(), abc.as_flat(), 3) != RT_ERR_OPEN { return 1133 }
  if rt_write_ppm(p_bad_dir.as_flat(), 2, 1, &rgb_extra) != -6 { return 1134 }

  let empty_p = tensor<u8>[0](0)
  let nul_p: [u8; 4] = [97, 0, 98, 99]
  if rt_file_size_bytes(empty_p.as_flat()) != -1 || rt_file_size_bytes(&nul_p) != -5 { return 1135 }
  if rt_file_read_u8_at(empty_p.as_flat(), 0) != -1 || rt_file_read_u8_at(&nul_p, 0) != -5 { return 1136 }
  if rt_write_bytes(empty_p.as_flat(), abc.as_flat()) != -1 || rt_write_bytes(&nul_p, abc.as_flat()) != -5 { return 1137 }
  if rt_append_bytes_len(empty_p.as_flat(), abc.as_flat(), 1) != -1 || rt_append_bytes_len(&nul_p, abc.as_flat(), 1) != -5 { return 1138 }
  if rt_read_bytes(empty_p.as_flat(), rbuf.as_flat_mut()) != -1 || rt_read_bytes(&nul_p, rbuf.as_flat_mut()) != -5 { return 1139 }
  if rt_write_ppm(empty_p.as_flat(), 2, 1, &rgb_extra) != -1 || rt_write_ppm(&nul_p, 2, 1, &rgb_extra) != -5 { return 1140 }

  // Negative fd fail-closed
  if rt_read_fd_byte(-1) != RT_ERR_BOUNDS { return 1141 }
  if rt_read_fd_bytes(-1, rbuf.as_flat_mut()) != RT_ERR_BOUNDS { return 1142 }
  if rt_read_fd_line(-1, rbuf.as_flat_mut()) != RT_ERR_BOUNDS { return 1143 }

  remove_if_exists(p_bin_s)
  remove_if_exists(p_app_s)
  remove_if_exists(p_empty_s)
  remove_if_exists(p_ppm_s)
  0
}

// ============================================================================
// Test 12: POSIX fd Byte/Bytes/Line Readers ([31..33])
// ============================================================================

#test
pub fn test_rt_fd_read_and_line() -> i32 {
  let p_s = "/tmp/w453_rt_test_lines.txt"
  remove_if_exists(p_s)
  let p = str_to_tensor(p_s)
  let cp = c_path_of(p_s)
  let content = str_to_tensor("alpha\r\nbeta_long_line\ngamma")
  if rt_write_bytes(p.as_flat(), content.as_flat()) != 27 { return 1201 }

  // Test rt_read_fd_line (CRLF strip, overlong truncation + drain, final non-LF line, EOF)
  let fd1 = open(&cp[0] as *u8, RT_O_RDONLY)
  if fd1 < 0 { return 1202 }
  let mut lbuf: [u8; 6] = [0, 0, 0, 0, 0, 0]
  let n1 = rt_read_fd_line(fd1, &mut lbuf)
  if n1 != 5 || !bytes_eq_str(&lbuf, 5, "alpha") { let _ = close(fd1); return 1203 }
  let n2 = rt_read_fd_line(fd1, &mut lbuf)
  if n2 != 6 || !bytes_eq_str(&lbuf, 6, "beta_l") { let _ = close(fd1); return 1204 }
  let n3 = rt_read_fd_line(fd1, &mut lbuf)
  if n3 != 5 || !bytes_eq_str(&lbuf, 5, "gamma") { let _ = close(fd1); return 1205 }
  let n4 = rt_read_fd_line(fd1, &mut lbuf)
  if n4 != -1 { let _ = close(fd1); return 1206 }
  if close(fd1) != 0 { return 1207 }

  // Test rt_read_fd_byte and rt_read_fd_bytes
  let fd2 = open(&cp[0] as *u8, RT_O_RDONLY)
  if fd2 < 0 { return 1208 }
  if rt_read_fd_byte(fd2) != ('a' as i64) { let _ = close(fd2); return 1209 }
  if rt_read_fd_byte(fd2) != ('l' as i64) { let _ = close(fd2); return 1210 }
  let mut bbuf = tensor<u8>[32](0)
  let ng = rt_read_fd_bytes(fd2, bbuf.as_flat_mut())
  if ng != 25 || bbuf[0] != ('p' as u8) || bbuf[24] != ('a' as u8) { let _ = close(fd2); return 1211 }
  if rt_read_fd_byte(fd2) != -1 { let _ = close(fd2); return 1212 }
  if rt_read_fd_bytes(fd2, bbuf.as_flat_mut()) != 0 { let _ = close(fd2); return 1213 }
  if close(fd2) != 0 { return 1214 }

  // Closed fd fails closed with RT_ERR_IO (-7)
  if rt_read_fd_byte(fd2) != RT_ERR_IO { return 1215 }
  if rt_read_fd_bytes(fd2, bbuf.as_flat_mut()) != RT_ERR_IO { return 1216 }
  if rt_read_fd_line(fd2, &mut lbuf) != RT_ERR_IO { return 1217 }

  remove_if_exists(p_s)
  0
}

// ============================================================================
// Test 13: Monotonic Clock & Hardware Topology ([40..42])
// ============================================================================

#test
pub fn test_rt_clock_and_hw_topology() -> i32 {
  let t0 = rt_now_ns()
  if t0 == 0u64 { return 1301 }
  let mut spin: u64 = 0u64
  for i in 0..10000 {
    spin = wrapping_add(spin, i as u64)
  }
  let t1 = rt_now_ns()
  let t2 = rt_now_ns()
  if t1 < t0 || t2 < t1 { return 1302 }
  if spin == 0u64 { return 1303 }

  let cpus = rt_hw_num_cpus()
  if cpus < 1u32 || cpus > 256u32 { return 1304 }

  let page = rt_hw_page_bytes()
  if page < 4096 || !is_pow2_usize(page) { return 1305 }
  if phase_hw_cacheline_bytes() != RT_CACHELINE_ALIGN { return 1306 }
  if phase_hw_cacheline_bytes() != rt_hw_cacheline_bytes() { return 1307 }
  if phase_hw_page_bytes() != page { return 1308 }
  if rt_hw_page_bytes_from_sysconf(RT_I64_MIN) != RT_PAGE_ALIGN_DEFAULT { return 1309 }
  if rt_hw_page_bytes_from_sysconf(-16384) != RT_PAGE_ALIGN_DEFAULT { return 1310 }
  if rt_hw_page_bytes_from_sysconf(-1) != RT_PAGE_ALIGN_DEFAULT { return 1311 }
  if rt_hw_page_bytes_from_sysconf(0) != RT_PAGE_ALIGN_DEFAULT { return 1312 }
  if rt_hw_page_bytes_from_sysconf(1) != 1 { return 1313 }
  if rt_hw_page_bytes_from_sysconf(4096) != 4096 { return 1314 }
  if rt_hw_page_bytes_from_sysconf(16384) != 16384 { return 1315 }
  if rt_hw_page_bytes_from_sysconf(65536) != 65536 { return 1316 }
  if rt_hw_page_bytes_from_sysconf(RT_I64_MAX) != RT_I64_MAX as usize { return 1317 }
  0
}

// ============================================================================
// Test 14: Multi-Core Apple GCD rt_par_for & rt_par_for_raw ([43])
// ============================================================================

fn test_write_u64_slot(base: *mut u8, slot_idx: usize, val: u64) {
  let src: [u64; 1] = [val]
  let dst: *mut u8 = ((base as usize) + slot_idx * 128usize) as *mut u8
  let _ = memcpy(dst, ((&src[0] as *u64) as usize) as *u8, 8usize)
}

fn test_raw_par_cb(ctx: *mut u8, idx: usize) {
  let mut acc: u64 = (idx as u64) * 13u64 + 7u64
  for k in 0..256 {
    acc = wrapping_add(acc, (k as u64) ^ (idx as u64))
  }
  test_write_u64_slot(ctx, idx, acc)
}

fn test_splitmix_chain(seed: u64, steps: usize) -> u64 {
  let mut st: u64 = seed
  let mut acc: u64 = 0u64
  for _k in 0..steps {
    acc = acc ^ rt_splitmix64_next(&mut st)
  }
  acc
}

fn test_par_for_work(out_base: *mut u8, tid_base: *mut u8, i: usize) {
  let s = test_splitmix_chain((i as u64) + 1u64, 50000)
  test_write_u64_slot(out_base, i, s)
  test_write_u64_slot(tid_base, i, pthread_self() as u64)
}

fn test_par_ranges_record(s_base: *mut u8, e_base: *mut u8, cid: usize, lo: usize, hi: usize) {
  test_write_u64_slot(s_base, cid, lo as u64)
  test_write_u64_slot(e_base, cid, hi as u64)
}

fn test_sum_affine_f64(lo: usize, hi: usize) -> f64 {
  let mut s = 0.0
  for i in lo..hi {
    s = s + ((i as f64) * 0.25 + 1.0)
  }
  s
}

#test
pub fn test_rt_par_for_and_raw() -> i32 {
  // 0-count must be a safe no-op even with NULL raw callback
  rt_par_for_raw(0, 0usize as *mut u8, |c: *mut u8, i: usize| test_raw_par_cb(c, i))
  rt_par_for(0, 0, |i: usize| test_write_u64_slot(0usize as *mut u8, i, 0u64))

  // 128B cache-line-spaced slots (64 * 16 u64s = 8192 B, zero false sharing)
  let count: usize = 64
  let mut out = tensor<u64>[count * 16](0u64)
  let out_base: *mut u8 = ((&mut out[0] as *mut u64) as usize) as *mut u8

  // Serial path (nthreads = 1)
  rt_par_for(count, 1, |i: usize| test_write_u64_slot(out_base, i, (i as u64) * 5u64 + 11u64))
  for i in 0..count {
    if out[i * 16] != (i as u64) * 5u64 + 11u64 { return 1401 }
  }

  // Multi-core GCD path (nthreads = 0 -> all online CPUs)
  let mut tids = tensor<u64>[count * 16](0u64)
  let tid_base: *mut u8 = ((&mut tids[0] as *mut u64) as usize) as *mut u8
  rt_par_for(count, 0, |i: usize| test_par_for_work(out_base, tid_base, i))
  for i in 0..count {
    let want = test_splitmix_chain((i as u64) + 1u64, 50000)
    if out[i * 16] != want { return 1402 }
    if tids[i * 16] == 0u64 { return 1403 }
  }
  // Verify multiple OS threads actually executed when hw_num_cpus > 1
  let mut distinct_tids: usize = 0
  for i in 0..count {
    let cur = tids[i * 16]
    let mut seen = false
    for p in 0..i {
      if tids[p * 16] == cur { seen = true }
    }
    if !seen { distinct_tids += 1 }
  }
  if rt_hw_num_cpus() > 1u32 && distinct_tids < 2 { return 1404 }

  // Direct C-ABI raw callback path (rt_par_for_raw)
  let mut raw_out = tensor<u64>[count * 16](0u64)
  let raw_base: *mut u8 = ((&mut raw_out[0] as *mut u64) as usize) as *mut u8
  rt_par_for_raw(count, raw_base, |c: *mut u8, i: usize| test_raw_par_cb(c, i))
  for i in 0..count {
    let mut want: u64 = (i as u64) * 13u64 + 7u64
    for k in 0..256 {
      want = wrapping_add(want, (k as u64) ^ (i as u64))
    }
    if raw_out[i * 16] != want { return 1405 }
  }
  0
}

// ============================================================================
// Test 15: Multi-Core Apple GCD rt_par_for_ranges ([44])
// ============================================================================

#test
pub fn test_rt_par_for_ranges() -> i32 {
  // total == 0 must not invoke body
  let mut hit0 = tensor<u64>[16](0u64)
  let hit0_base: *mut u8 = ((&mut hit0[0] as *mut u64) as usize) as *mut u8
  rt_par_for_ranges(0, 8, 0, |cid: usize, _s: usize, _e: usize| test_write_u64_slot(hit0_base, cid, 1u64))
  if hit0[0] != 0u64 { return 1501 }

  // Odd total = 7, num_chunks = 3 -> [0,3), [3,5), [5,7)
  let mut starts = tensor<u64>[3 * 16](999u64)
  let mut ends = tensor<u64>[3 * 16](999u64)
  let s_base: *mut u8 = ((&mut starts[0] as *mut u64) as usize) as *mut u8
  let e_base: *mut u8 = ((&mut ends[0] as *mut u64) as usize) as *mut u8
  rt_par_for_ranges(7, 3, 0, |cid: usize, lo: usize, hi: usize| test_par_ranges_record(s_base, e_base, cid, lo, hi))
  if starts[0] != 0u64 || ends[0] != 3u64 { return 1502 }
  if starts[16] != 3u64 || ends[16] != 5u64 { return 1503 }
  if starts[32] != 5u64 || ends[32] != 7u64 { return 1504 }

  // Large prime total = 100003 with 80 chunks (> 64) under multi-core GCD
  let chunks: usize = 80
  let total: usize = 100003
  let mut c_starts = tensor<u64>[chunks * 16](0u64)
  let mut c_ends = tensor<u64>[chunks * 16](0u64)
  let cs_base: *mut u8 = ((&mut c_starts[0] as *mut u64) as usize) as *mut u8
  let ce_base: *mut u8 = ((&mut c_ends[0] as *mut u64) as usize) as *mut u8
  rt_par_for_ranges(total, chunks, 0, |cid: usize, lo: usize, hi: usize| test_par_ranges_record(cs_base, ce_base, cid, lo, hi))
  let mut cursor: u64 = 0u64
  for c in 0..chunks {
    if c_starts[c * 16] != cursor { return 1505 }
    if c_ends[c * 16] <= cursor { return 1506 }
    cursor = c_ends[c * 16]
  }
  if cursor != total as u64 { return 1507 }

  // Single-item clamping (num_chunks > total)
  rt_par_for_ranges(1, 32, 0, |cid: usize, lo: usize, hi: usize| test_par_ranges_record(s_base, e_base, cid, lo, hi))
  if starts[0] != 0u64 || ends[0] != 1u64 { return 1508 }
  0
}

// ============================================================================
// Test 16: Multi-Core rt_par_reduce_{f64,f32,i64} + Top-Level Fn Callbacks ([45..47])
// ============================================================================

fn test_comb_add_f64(a: f64, b: f64) -> f64 { a + b }
fn test_comb_max_f64(a: f64, b: f64) -> f64 { if a >= b { a } else { b } }
fn test_comb_add_f32(a: f32, b: f32) -> f32 { a + b }
fn test_comb_add_i64(a: i64, b: i64) -> i64 { wrapping_add(a as u64, b as u64) as i64 }
fn test_comb_hash_i64(a: i64, b: i64) -> i64 {
  wrapping_add(wrapping_mul(a as u64, 31u64), b as u64) as i64
}

#test
pub fn test_rt_par_reduce_all_types() -> i32 {
  // Empty input must return exact identity without invoking callbacks
  if rt_par_reduce_f64(0, 8, 0, -123.5, |_s: usize, _e: usize| 999.0, test_comb_add_f64) != -123.5 {
    return 1601
  }
  if rt_par_reduce_f32(0, 8, 0, 42.25f32, |_s: usize, _e: usize| 999.0f32, test_comb_add_f32) != 42.25f32 {
    return 1602
  }
  if rt_par_reduce_i64(0, 8, 0, 987654321, |_s: usize, _e: usize| 999, test_comb_add_i64) != 987654321 {
    return 1603
  }

  // Single chunk must still apply combine_fn(identity, chunk_fn(0, total))
  if rt_par_reduce_f64(1, 8, 0, 10.5, |s: usize, e: usize| (e - s) as f64, test_comb_add_f64) != 11.5 {
    return 1604
  }
  if rt_par_reduce_f32(1, 8, 0, 10.5f32, |s: usize, e: usize| (e - s) as f32, test_comb_add_f32) != 11.5f32 {
    return 1605
  }
  if rt_par_reduce_i64(1, 8, 0, 100, |s: usize, e: usize| (e - s) as i64, test_comb_add_i64) != 101 {
    return 1606
  }

  // Multi-core f64 reduce with top-level fn chunk_fn AND top-level fn combine_fn
  let n: usize = 50003
  let r64_ser = rt_par_reduce_f64(n, 16, 1, 0.0, test_sum_affine_f64, test_comb_add_f64)
  let r64_par = rt_par_reduce_f64(n, 16, 0, 0.0, test_sum_affine_f64, test_comb_add_f64)
  if bitcast_f64_u64(r64_ser) != bitcast_f64_u64(r64_par) { return 1607 }

  // Non-zero identity max reduction over 80 chunks (> 64)
  let max_par = rt_par_reduce_f64(
    n, 80, 0, -1000000.0,
    |lo: usize, hi: usize| (hi as f64) - (lo as f64) * 0.5,
    test_comb_max_f64
  )
  let max_ser = rt_par_reduce_f64(
    n, 80, 1, -1000000.0,
    |lo: usize, hi: usize| (hi as f64) - (lo as f64) * 0.5,
    test_comb_max_f64
  )
  if bitcast_f64_u64(max_par) != bitcast_f64_u64(max_ser) { return 1608 }

  // Multi-core f32 reduce (80 chunks) bit-exact vs serial
  let r32_ser = rt_par_reduce_f32(
    n, 80, 1, 1.5f32,
    |lo: usize, hi: usize| ((hi - lo) as f32) * 0.125f32,
    test_comb_add_f32
  )
  let r32_par = rt_par_reduce_f32(
    n, 80, 0, 1.5f32,
    |lo: usize, hi: usize| ((hi - lo) as f32) * 0.125f32,
    test_comb_add_f32
  )
  if bitcast_f32_u32(r32_ser) != bitcast_f32_u32(r32_par) { return 1609 }

  // Order-sensitive non-commutative i64 polynomial hash combine (proves strict 0..chunks combine order!)
  let h_ser = rt_par_reduce_i64(
    n, 80, 1, 17,
    |lo: usize, hi: usize| wrapping_add((lo as u64) * 7u64, hi as u64) as i64,
    test_comb_hash_i64
  )
  let h_par = rt_par_reduce_i64(
    n, 80, 0, 17,
    |lo: usize, hi: usize| wrapping_add((lo as u64) * 7u64, hi as u64) as i64,
    test_comb_hash_i64
  )
  if h_ser != h_par { return 1610 }

  // i64 wrapping extrema (i64::MAX + 1 wraps cleanly)
  let wrap_res = rt_par_reduce_i64(
    1024, 16, 0, RT_I64_MAX,
    |lo: usize, hi: usize| (hi - lo) as i64,
    test_comb_add_i64
  )
  let want_wrap = wrapping_add(RT_I64_MAX as u64, 1024u64) as i64
  if wrap_res != want_wrap { return 1611 }
  0
}

// ============================================================================
// Test 17: Multi-Core rt_par_sum_{f64,f32,i64} 3-Way Bit-Exact Parity vs C ([28..30])
// ============================================================================

#test
pub fn test_rt_par_sum_multicore_parity() -> i32 {
  let n: usize = 131077
  let mut df64 = tensor<f64>[n](0.0)
  let mut df32 = tensor<f32>[n](0.0f32)
  let mut di64 = tensor<i64>[n](0)
  for i in 0..n {
    let k = (i % 997) as i64 - 498
    df64[i] = (k as f64) * 0.375 + ((i % 13) as f64) * 0.0625
    df32[i] = (k as f32) * 0.25f32 + ((i % 7) as f32) * 0.125f32
    di64[i] = wrapping_mul((i as u64) + 1u64, 1000003u64) as i64
  }
  let eff_n = rt_par_effective_threads(0)

  // f64: 3-way bit-exact parity (multi-core slice rt_par_sum_f64 vs serial chunked vs pure-Phase C-ABI phase_par_sum_f64)
  let s64_par = rt_par_sum_f64(df64.as_flat(), 0)
  let s64_chk = rt_par_sum_f64_chunked(df64.as_flat(), eff_n)
  let s64_c = phase_par_sum_f64(&df64[0] as *f64, n)
  if bitcast_f64_u64(s64_par) != bitcast_f64_u64(s64_chk) { return 1701 }
  if bitcast_f64_u64(s64_par) != bitcast_f64_u64(s64_c) { return 1702 }

  // f32: 3-way bit-exact parity
  let s32_par = rt_par_sum_f32(df32.as_flat(), 0)
  let s32_chk = rt_par_sum_f32_chunked(df32.as_flat(), eff_n)
  let s32_c = phase_par_sum_f32(&df32[0] as *f32, n)
  if bitcast_f32_u32(s32_par) != bitcast_f32_u32(s32_chk) { return 1703 }
  if bitcast_f32_u32(s32_par) != bitcast_f32_u32(s32_c) { return 1704 }

  // i64: 3-way exact wrapping parity
  let si64_par = rt_par_sum_i64(di64.as_flat(), 0)
  let si64_chk = rt_par_sum_i64_chunked(di64.as_flat(), eff_n)
  let si64_c = phase_par_sum_i64(&di64[0] as *i64, n)
  if si64_par != si64_chk || si64_par != si64_c { return 1705 }

  // NULL with len == 0 must return 0 without trapping
  if phase_par_sum_f64(0usize as *f64, 0) != 0.0 { return 1712 }
  if phase_par_sum_f32(0usize as *f32, 0) != 0.0f32 { return 1713 }
  if phase_par_sum_i64(0usize as *i64, 0) != 0 { return 1714 }

  // Empty & sub-threshold fast paths
  let empty64 = tensor<f64>[0](0.0)
  let empty32 = tensor<f32>[0](0.0f32)
  let emptyi = tensor<i64>[0](0)
  if rt_par_sum_f64(empty64.as_flat(), 0) != 0.0 { return 1706 }
  if rt_par_sum_f32(empty32.as_flat(), 0) != 0.0f32 { return 1707 }
  if rt_par_sum_i64(emptyi.as_flat(), 0) != 0 { return 1708 }
  let small64 = tensor<f64>[100](2.5)
  if rt_par_sum_f64(small64.as_flat(), 0) != 250.0 { return 1709 }
  let small32 = tensor<f32>[100](1.25f32)
  if rt_par_sum_f32(small32.as_flat(), 0) != 125.0f32 { return 1710 }
  let smalli = tensor<i64>[100](7)
  if rt_par_sum_i64(smalli.as_flat(), 0) != 700 { return 1711 }
  0
}

// ============================================================================
// Test 18: Weight-Based Threshold, Fixed Chunks & Portable Pthread Dispatch
// ============================================================================

fn test_f64_bits(x: f64) -> u64 {
  let mut v: f64 = x
  let p = ((&mut v as *mut f64) as usize) as *u64
  unsafe { *p }
}

fn test_pth_write(base: *mut u8, idx: usize) {
  let p = ((base as usize) + idx * 8) as *mut u64
  unsafe { *p = (idx as u64) * 17u64 + 3u64 }
}

pub fn test_rt_par_weight_and_fixed_chunks() -> i32 {
  if rt_par_should_share(0u64, 1000000) { return 1801 }
  if rt_par_should_share(10u64, 100) { return 1802 }
  if !rt_par_should_share(10000u64, 7) { return 1803 }
  if !rt_par_should_share(50000u64, 1) { return 1804 }
  if rt_par_fixed_chunks(0, 0) != 0 { return 1805 }
  if rt_par_fixed_chunks(8, 0) != 8 { return 1806 }
  if rt_par_fixed_chunks(100003, 0) != 16 { return 1807 }
  if rt_par_fixed_chunks(10, 32) != 10 { return 1808 }
  let n: usize = 100003
  let r1 = rt_par_reduce_f64(n, 0, 1, 0.0, test_sum_affine_f64, test_comb_add_f64)
  let r2 = rt_par_reduce_f64(n, 0, 2, 0.0, test_sum_affine_f64, test_comb_add_f64)
  let r4 = rt_par_reduce_f64(n, 0, 4, 0.0, test_sum_affine_f64, test_comb_add_f64)
  let ra = rt_par_reduce_f64(n, 0, 0, 0.0, test_sum_affine_f64, test_comb_add_f64)
  let b1 = test_f64_bits(r1)
  if b1 != test_f64_bits(r2) || b1 != test_f64_bits(r4) || b1 != test_f64_bits(ra) {
    return 1809
  }
  let mut pth_out = tensor<u64>[32](0u64)
  let pth_base = (&mut pth_out[0] as *mut u64) as *mut u8
  rt_par_apply_pthreads(32, 4, pth_base, |c: *mut u8, i: usize| test_pth_write(c, i))
  for i in 0..32 {
    if pth_out[i] != (i as u64) * 17u64 + 3u64 { return 1810 }
  }
  0
}

// ============================================================================
// Test 19: Multi-Core 8-Heavy-Round Parity & Alternate-Dataset Bit-Exact f64 Sum
// ============================================================================

fn test_heavy8_round(base: *mut u8, idx: usize) {
  let mut x: u64 = wrapping_add(wrapping_mul(idx as u64, 0x9E3779B97F4A7C15u64), 17u64)
  for k in 0usize..200000usize {
    x = wrapping_mul(x ^ (x >> 30u64), 0xBF58476D1CE4E5B9u64)
    x = wrapping_add(x, k as u64)
  }
  test_write_u64_slot(base, idx, x)
}

#test
pub fn test_rt_par_heavy8_and_alt_f64() -> i32 {
  let mut s_out = tensor<u64>[8 * 16](0u64)
  let mut p_out = tensor<u64>[8 * 16](0u64)
  let sb = (&mut s_out[0] as *mut u64) as *mut u8
  let pb = (&mut p_out[0] as *mut u64) as *mut u8
  rt_par_for(8, 1, |i: usize| test_heavy8_round(sb, i))
  rt_par_for(8, 0, |i: usize| test_heavy8_round(pb, i))
  for i in 0usize..8usize {
    if s_out[i * 16] != p_out[i * 16] { return 1901 }
  }
  // Independent non-power-of-two alternating-sign f64 array (131071 items)
  let n: usize = 131071
  let mut xs = tensor<f64>[n](0.0)
  for i in 0usize..n {
    let sign = if (i % 2usize) == 0usize { 1.0 } else { -1.0 }
    xs[i] = sign * ((i as f64) * 0.314159265 + 1.0) / (((i % 89usize) as f64) + 1.0)
  }
  let a1 = rt_par_sum_f64(&xs[0..n], 1)
  let a2 = rt_par_sum_f64(&xs[0..n], 2)
  let a4 = rt_par_sum_f64(&xs[0..n], 4)
  let aa = rt_par_sum_f64(&xs[0..n], 0)
  let b1 = test_f64_bits(a1)
  if b1 != test_f64_bits(a2) || b1 != test_f64_bits(a4) || b1 != test_f64_bits(aa) {
    return 1902
  }
  0
}

pub fn main() -> i32 {
  let r1 = test_rt_checked_math_and_align()
  if r1 != 0 { println("FAIL test_rt_checked_math_and_align: code={r1}"); return r1 }
  let r2 = test_rt_byte_memory_helpers()
  if r2 != 0 { println("FAIL test_rt_byte_memory_helpers: code={r2}"); return r2 }
  let r3 = test_rt_fmt_f64_and_hex()
  if r3 != 0 { println("FAIL test_rt_fmt_f64_and_hex: code={r3}"); return r3 }
  let r4 = test_rt_parse_integers()
  if r4 != 0 { println("FAIL test_rt_parse_integers: code={r4}"); return r4 }
  let r5 = test_rt_utf8_strict()
  if r5 != 0 { println("FAIL test_rt_utf8_strict: code={r5}"); return r5 }
  let r6 = test_rt_prng_parity()
  if r6 != 0 { println("FAIL test_rt_prng_parity: code={r6}"); return r6 }
  let r7 = test_rt_slab_registry()
  if r7 != 0 { println("FAIL test_rt_slab_registry: code={r7}"); return r7 }
  let r8 = test_rt_cli_args()
  if r8 != 0 { println("FAIL test_rt_cli_args: code={r8}"); return r8 }
  let r9 = test_rt_aligned_alloc_and_region()
  if r9 != 0 { println("FAIL test_rt_aligned_alloc_and_region: code={r9}"); return r9 }
  let r10 = test_rt_par_sums_and_core_helpers()
  if r10 != 0 { println("FAIL test_rt_par_sums_and_core_helpers: code={r10}"); return r10 }
  let r11 = test_rt_file_io_and_ppm()
  if r11 != 0 { println("FAIL test_rt_file_io_and_ppm: code={r11}"); return r11 }
  let r12 = test_rt_fd_read_and_line()
  if r12 != 0 { println("FAIL test_rt_fd_read_and_line: code={r12}"); return r12 }
  let r13 = test_rt_clock_and_hw_topology()
  if r13 != 0 { println("FAIL test_rt_clock_and_hw_topology: code={r13}"); return r13 }
  let r14 = test_rt_par_for_and_raw()
  if r14 != 0 { println("FAIL test_rt_par_for_and_raw: code={r14}"); return r14 }
  let r15 = test_rt_par_for_ranges()
  if r15 != 0 { println("FAIL test_rt_par_for_ranges: code={r15}"); return r15 }
  let r16 = test_rt_par_reduce_all_types()
  if r16 != 0 { println("FAIL test_rt_par_reduce_all_types: code={r16}"); return r16 }
  let r17 = test_rt_par_sum_multicore_parity()
  if r17 != 0 { println("FAIL test_rt_par_sum_multicore_parity: code={r17}"); return r17 }
  let r18 = test_rt_par_weight_and_fixed_chunks()
  if r18 != 0 { println("FAIL test_rt_par_weight_and_fixed_chunks: code={r18}"); return r18 }
  let r19 = test_rt_par_heavy8_and_alt_f64()
  if r19 != 0 { println("FAIL test_rt_par_heavy8_and_alt_f64: code={r19}"); return r19 }
  println("ALL STD/CORE/RT TESTS PASSED (19/19)")
  0
}
