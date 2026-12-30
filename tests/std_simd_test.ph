// tests/std_simd_test.ph:
// Standalone pure safe Phase verification suite for std/simd.ph (Google Highway portable SIMD).
// Verifies:
//   1. F64x2 and F32x4 ops (new, splat, zero, load, store, add, sub, mul, fma, min, max, clamp, hsum, dot)
//   2. I32x4 and U32x4 ops + signed MIN/MAX wrapping + bitwise/rotl ops
//   3. I16x8 and U8x16 ops + extreme signed/unsigned values + abs_diff/sad/widening dot
//   4. All slice batch kernels (sad_u8, dot_i16, axpy_f32, saxpy_i16, dot_f32, axpy_f64,
//      dot_f64, add_i32, clamp_f32, arx_quarter_round_u32, arx_mix_rounds_u32) against scalar
//      reference implementations across 0-len, odd tail lengths, large sizes, extreme values,
//      canary guard preservation, and the IETF RFC 8439 Section 2.1.1 ChaCha20 test vector
//   5. Fail-closed checked contract wrappers (OOB, short slice, usize::MAX wraparound,
//      length mismatches, inverted clamp bounds, untouched output sentinels)

use std::simd;

fn sm64_next(state: &mut u64) -> u64 {
  *state = wrapping_add(*state, 0x9e3779b97f4a7c15u64)
  let mut z: u64 = *state
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

fn f64_bit_eq(a: f64, b: f64) -> bool {
  bitcast_f64_u64(a) == bitcast_f64_u64(b)
}

fn f32_bit_eq(a: f32, b: f32) -> bool {
  bitcast_f32_u32(a) == bitcast_f32_u32(b)
}

fn abs_f64(x: f64) -> f64 {
  if x < 0.0 { -x } else { x }
}

fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 { -x } else { x }
}

fn scalar_arx_qr_step(a_in: u32, b_in: u32, c_in: u32, d_in: u32) -> (u32, u32, u32, u32) {
  let mut a: u32 = wrapping_add(a_in, b_in)
  let mut d: u32 = rotl32(d_in ^ a, 16u32)
  let mut c: u32 = wrapping_add(c_in, d)
  let mut b: u32 = rotl32(b_in ^ c, 12u32)
  a = wrapping_add(a, b)
  d = rotl32(d ^ a, 8u32)
  c = wrapping_add(c, d)
  b = rotl32(b ^ c, 7u32)
  (a, b, c, d)
}

// ============================================================================
// Test 1: F64x2 and F32x4 vector ops vs scalar reference
// ============================================================================

#test
pub fn test_simd_f64x2_and_f32x4_ops() -> i32 {
  if SIMD_LANES_F64X2 != 2usize || SIMD_LANES_F32X4 != 4usize { return 101 }

  // --- F64x2 ---
  let z64 = f64x2_zero()
  if !f64_bit_eq(z64.v0, 0.0) || !f64_bit_eq(z64.v1, 0.0) { return 102 }

  let s64 = f64x2_splat(-3.25)
  if !f64_bit_eq(s64.v0, -3.25) || !f64_bit_eq(s64.v1, -3.25) { return 103 }

  let mut buf64 = tensor<f64>[6](0.0)
  let mut bf64 = buf64.as_flat_mut()
  if bf64.len >= 6usize {
    bf64[0] = 10.5
    bf64[1] = -2.25
    bf64[2] = 4.5
    bf64[3] = -8.75
    bf64[4] = 1.125
    bf64[5] = 99.0
  }

  let a64 = f64x2_load(buf64.as_flat(), 1usize)
  let b64 = f64x2_load(buf64.as_flat(), 3usize)
  if !f64_bit_eq(a64.v0, -2.25) || !f64_bit_eq(a64.v1, 4.5) { return 104 }
  if !f64_bit_eq(b64.v0, -8.75) || !f64_bit_eq(b64.v1, 1.125) { return 105 }

  let add64 = f64x2_add(a64, b64)
  if !f64_bit_eq(add64.v0, -2.25 + (-8.75)) || !f64_bit_eq(add64.v1, 4.5 + 1.125) { return 106 }

  let sub64 = f64x2_sub(a64, b64)
  if !f64_bit_eq(sub64.v0, -2.25 - (-8.75)) || !f64_bit_eq(sub64.v1, 4.5 - 1.125) { return 107 }

  let mul64 = f64x2_mul(a64, b64)
  if !f64_bit_eq(mul64.v0, (-2.25) * (-8.75)) || !f64_bit_eq(mul64.v1, 4.5 * 1.125) { return 108 }

  let c64 = f64x2_new(0.5, -1.5)
  let fma64 = f64x2_fma(a64, b64, c64)
  let exp_fma64_0 = (-2.25) * (-8.75) + 0.5
  let exp_fma64_1 = 4.5 * 1.125 + (-1.5)
  if abs_f64(fma64.v0 - exp_fma64_0) > 1e-14 || abs_f64(fma64.v1 - exp_fma64_1) > 1e-14 { return 109 }

  // Non-dyadic FMA tight accuracy check
  let nd_a = f64x2_new(1.3, -2.7)
  let nd_b = f64x2_new(0.7, 3.1)
  let nd_c = f64x2_new(-0.91, 8.37)
  let nd_fma = f64x2_fma(nd_a, nd_b, nd_c)
  if abs_f64(nd_fma.v0 - (1.3 * 0.7 - 0.91)) > 1e-14 { return 110 }
  if abs_f64(nd_fma.v1 - (-2.7 * 3.1 + 8.37)) > 1e-14 { return 111 }

  let min64 = f64x2_min(a64, b64)
  let max64 = f64x2_max(a64, b64)
  if !f64_bit_eq(min64.v0, -8.75) || !f64_bit_eq(min64.v1, 1.125) { return 112 }
  if !f64_bit_eq(max64.v0, -2.25) || !f64_bit_eq(max64.v1, 4.5) { return 113 }

  let cl64 = f64x2_clamp(f64x2_new(-5.0, 12.0), f64x2_splat(-1.0), f64x2_splat(3.5))
  if !f64_bit_eq(cl64.v0, -1.0) || !f64_bit_eq(cl64.v1, 3.5) { return 114 }

  if !f64_bit_eq(f64x2_hsum(a64), -2.25 + 4.5) { return 115 }
  if !f64_bit_eq(f64x2_dot(a64, b64), (-2.25) * (-8.75) + 4.5 * 1.125) { return 116 }

  let mut out64 = tensor<f64>[4](-77.0)
  f64x2_store(add64, out64.as_flat_mut(), 1usize)
  let o64 = out64.as_flat()
  if o64.len < 4usize { return 117 }
  if !f64_bit_eq(o64[0], -77.0) || !f64_bit_eq(o64[1], add64.v0) || !f64_bit_eq(o64[2], add64.v1) || !f64_bit_eq(o64[3], -77.0) {
    return 118
  }

  // --- F32x4 ---
  let z32 = f32x4_zero()
  if !f32_bit_eq(z32.v0, 0.0f32) || !f32_bit_eq(z32.v3, 0.0f32) { return 119 }

  let s32 = f32x4_splat(2.75f32)
  if !f32_bit_eq(s32.v0, 2.75f32) || !f32_bit_eq(s32.v1, 2.75f32) || !f32_bit_eq(s32.v2, 2.75f32) || !f32_bit_eq(s32.v3, 2.75f32) {
    return 120
  }

  let mut buf32 = tensor<f32>[10](0.0f32)
  let mut bf32 = buf32.as_flat_mut()
  if bf32.len >= 10usize {
    bf32[0] = 99.0f32
    bf32[1] = -1.5f32
    bf32[2] = 2.25f32
    bf32[3] = -0.5f32
    bf32[4] = 4.0f32
    bf32[5] = 3.0f32
    bf32[6] = -4.5f32
    bf32[7] = 8.0f32
    bf32[8] = -2.0f32
    bf32[9] = -99.0f32
  }

  let a32 = f32x4_load(buf32.as_flat(), 1usize)
  let b32 = f32x4_load(buf32.as_flat(), 5usize)
  let add32 = f32x4_add(a32, b32)
  if !f32_bit_eq(add32.v0, 1.5f32) || !f32_bit_eq(add32.v1, -2.25f32) || !f32_bit_eq(add32.v2, 7.5f32) || !f32_bit_eq(add32.v3, 2.0f32) {
    return 121
  }

  let sub32 = f32x4_sub(a32, b32)
  if !f32_bit_eq(sub32.v0, -4.5f32) || !f32_bit_eq(sub32.v1, 6.75f32) || !f32_bit_eq(sub32.v2, -8.5f32) || !f32_bit_eq(sub32.v3, 6.0f32) {
    return 122
  }

  let mul32 = f32x4_mul(a32, b32)
  if !f32_bit_eq(mul32.v0, -4.5f32) || !f32_bit_eq(mul32.v1, -10.125f32) || !f32_bit_eq(mul32.v2, -4.0f32) || !f32_bit_eq(mul32.v3, -8.0f32) {
    return 123
  }

  let c32 = f32x4_new(0.25f32, 1.0f32, -2.0f32, 3.5f32)
  let fma32 = f32x4_fma(a32, b32, c32)
  if abs_f32(fma32.v0 - (-4.25f32)) > 1e-6f32 { return 124 }
  if abs_f32(fma32.v1 - (-9.125f32)) > 1e-6f32 { return 125 }
  if abs_f32(fma32.v2 - (-6.0f32)) > 1e-6f32 { return 126 }
  if abs_f32(fma32.v3 - (-4.5f32)) > 1e-6f32 { return 127 }

  let min32 = f32x4_min(a32, b32)
  let max32 = f32x4_max(a32, b32)
  if !f32_bit_eq(min32.v0, -1.5f32) || !f32_bit_eq(min32.v1, -4.5f32) || !f32_bit_eq(min32.v2, -0.5f32) || !f32_bit_eq(min32.v3, -2.0f32) {
    return 128
  }
  if !f32_bit_eq(max32.v0, 3.0f32) || !f32_bit_eq(max32.v1, 2.25f32) || !f32_bit_eq(max32.v2, 8.0f32) || !f32_bit_eq(max32.v3, 4.0f32) {
    return 129
  }

  let cl32 = f32x4_clamp(f32x4_new(-10.0f32, 0.5f32, 2.5f32, 100.0f32), f32x4_splat(-1.0f32), f32x4_splat(2.0f32))
  if !f32_bit_eq(cl32.v0, -1.0f32) || !f32_bit_eq(cl32.v1, 0.5f32) || !f32_bit_eq(cl32.v2, 2.0f32) || !f32_bit_eq(cl32.v3, 2.0f32) {
    return 130
  }

  let hs32 = f32x4_hsum(a32)
  if abs_f32(hs32 - 4.25f32) > 1e-6f32 { return 131 }
  let dt32 = f32x4_dot(a32, b32)
  if abs_f32(dt32 - (-26.625f32)) > 1e-6f32 { return 132 }

  let mut out32 = tensor<f32>[6](123.0f32)
  f32x4_store(mul32, out32.as_flat_mut(), 1usize)
  let o32 = out32.as_flat()
  if o32.len < 6usize { return 133 }
  if !f32_bit_eq(o32[0], 123.0f32) || !f32_bit_eq(o32[1], mul32.v0) || !f32_bit_eq(o32[4], mul32.v3) || !f32_bit_eq(o32[5], 123.0f32) {
    return 134
  }

  0
}

// ============================================================================
// Test 2: I32x4 and U32x4 vector ops including signed MIN/MAX & bitwise/rotl
// ============================================================================

#test
pub fn test_simd_i32x4_and_u32x4_ops() -> i32 {
  if SIMD_LANES_I32X4 != 4usize || SIMD_LANES_U32X4 != 4usize { return 201 }

  let i32_min: i32 = -2147483647i32 - 1i32
  let i32_max: i32 = 2147483647i32

  let zi = i32x4_zero()
  if zi.v0 != 0i32 || zi.v3 != 0i32 { return 202 }
  let si = i32x4_splat(-42i32)
  if si.v0 != -42i32 || si.v1 != -42i32 || si.v2 != -42i32 || si.v3 != -42i32 { return 203 }

  let mut ibuf = tensor<i32>[8](0i32)
  let mut ibf = ibuf.as_flat_mut()
  if ibf.len >= 8usize {
    ibf[0] = i32_min
    ibf[1] = i32_max
    ibf[2] = -1000i32
    ibf[3] = 2500i32
    ibf[4] = -1i32
    ibf[5] = 1i32
    ibf[6] = 300i32
    ibf[7] = -400i32
  }
  let a = i32x4_load(ibuf.as_flat(), 0usize)
  let b = i32x4_load(ibuf.as_flat(), 4usize)

  // Wrapping add/sub on signed extremes
  let add_i = i32x4_add(a, b)
  if add_i.v0 != i32_max || add_i.v1 != i32_min || add_i.v2 != -700i32 || add_i.v3 != 2100i32 {
    return 204
  }
  let sub_i = i32x4_sub(a, b)
  if sub_i.v0 != wrapping_sub(i32_min, -1i32) || sub_i.v1 != i32_max - 1i32 || sub_i.v2 != -1300i32 || sub_i.v3 != 2900i32 {
    return 205
  }

  let mul_i = i32x4_mul(i32x4_new(-7i32, 12i32, 100000i32, -3i32), i32x4_new(5i32, -4i32, 100000i32, -9i32))
  if mul_i.v0 != -35i32 || mul_i.v1 != -48i32 || mul_i.v2 != wrapping_mul(100000i32, 100000i32) || mul_i.v3 != 27i32 {
    return 206
  }

  let fma_i = i32x4_fma(i32x4_new(2i32, -3i32, 4i32, -5i32), i32x4_new(10i32, 20i32, -30i32, -40i32), i32x4_new(1i32, 2i32, 3i32, 4i32))
  if fma_i.v0 != 21i32 || fma_i.v1 != -58i32 || fma_i.v2 != -117i32 || fma_i.v3 != 204i32 {
    return 207
  }

  let min_i = i32x4_min(a, b)
  let max_i = i32x4_max(a, b)
  if min_i.v0 != i32_min || min_i.v1 != 1i32 || min_i.v2 != -1000i32 || min_i.v3 != -400i32 { return 208 }
  if max_i.v0 != -1i32 || max_i.v1 != i32_max || max_i.v2 != 300i32 || max_i.v3 != 2500i32 { return 209 }

  let cl_i = i32x4_clamp(a, i32x4_splat(-500i32), i32x4_splat(1000i32))
  if cl_i.v0 != -500i32 || cl_i.v1 != 1000i32 || cl_i.v2 != -500i32 || cl_i.v3 != 1000i32 { return 210 }

  // Widening i64 hsum on 4 x i32::MIN must NOT overflow
  let hs_min = i32x4_hsum(i32x4_splat(i32_min))
  if hs_min != -8589934592i64 { return 211 }
  let hs_max = i32x4_hsum(i32x4_splat(i32_max))
  if hs_max != 8589934588i64 { return 212 }

  let dot_i = i32x4_dot(i32x4_new(i32_min, i32_max, -1000i32, 2500i32), i32x4_new(-1i32, 2i32, 300i32, -400i32))
  let exp_dot_i: i64 = (i32_min as i64) * (-1i64) + (i32_max as i64) * 2i64 + (-1000i64) * 300i64 + 2500i64 * (-400i64)
  if dot_i != exp_dot_i { return 213 }

  let mut iout = tensor<i32>[6](777i32)
  i32x4_store(fma_i, iout.as_flat_mut(), 1usize)
  let io = iout.as_flat()
  if io.len < 6usize { return 214 }
  if io[0] != 777i32 || io[1] != 21i32 || io[4] != 204i32 || io[5] != 777i32 { return 215 }

  // --- U32x4 ---
  let u32_max: u32 = 4294967295u32
  let ua = u32x4_new(0u32, u32_max, 0x12345678u32, 0xdeadbeefu32)
  let ub = u32x4_new(1u32, 1u32, 0x87654321u32, 0x00000011u32)
  let uadd = u32x4_add(ua, ub)
  if uadd.v0 != 1u32 || uadd.v1 != 0u32 || uadd.v2 != 0x99999999u32 || uadd.v3 != 0xdeadbf00u32 { return 216 }
  let usub = u32x4_sub(ua, ub)
  if usub.v0 != u32_max || usub.v1 != u32_max - 1u32 { return 217 }
  let umul = u32x4_mul(u32x4_new(3u32, 65536u32, 7u32, 0u32), u32x4_new(9u32, 65536u32, 11u32, u32_max))
  if umul.v0 != 27u32 || umul.v1 != 0u32 || umul.v2 != 77u32 || umul.v3 != 0u32 { return 218 }
  let ufma = u32x4_fma(u32x4_splat(5u32), u32x4_new(1u32, 2u32, 3u32, 4u32), u32x4_splat(10u32))
  if ufma.v0 != 15u32 || ufma.v1 != 20u32 || ufma.v2 != 25u32 || ufma.v3 != 30u32 { return 219 }
  let umin = u32x4_min(ua, ub)
  let umax = u32x4_max(ua, ub)
  if umin.v0 != 0u32 || umin.v1 != 1u32 || umax.v1 != u32_max || umax.v3 != 0xdeadbeefu32 { return 220 }
  let ucl = u32x4_clamp(ua, u32x4_splat(10u32), u32x4_splat(1000u32))
  if ucl.v0 != 10u32 || ucl.v1 != 1000u32 || ucl.v2 != 1000u32 || ucl.v3 != 1000u32 { return 221 }

  let uxor = u32x4_xor(ua, ub)
  if uxor.v0 != 1u32 || uxor.v1 != (u32_max ^ 1u32) || uxor.v2 != (0x12345678u32 ^ 0x87654321u32) { return 222 }
  let uand = u32x4_and(ua, ub)
  let uor = u32x4_or(ua, ub)
  if uand.v1 != 1u32 || uor.v0 != 1u32 { return 223 }

  let r16 = u32x4_rotl(u32x4_new(0x12345678u32, 0x00000001u32, 0x80000000u32, 0xa5a55a5au32), 16u32)
  if r16.v0 != 0x56781234u32 || r16.v1 != 0x00010000u32 || r16.v2 != 0x00008000u32 || r16.v3 != 0x5a5aa5a5u32 {
    return 224
  }
  // Shift masking check: k = 32 -> 0, k = 39 -> 7
  let r32 = u32x4_rotl(ua, 32u32)
  if r32.v2 != ua.v2 || r32.v3 != ua.v3 { return 225 }
  let r39 = u32x4_rotl(ua, 39u32)
  if r39.v2 != rotl32(ua.v2, 7u32) || r39.v3 != rotl32(ua.v3, 7u32) { return 226 }

  if u32x4_hsum(u32x4_splat(u32_max)) != 4u64 * (u32_max as u64) { return 227 }
  if u32x4_dot(u32x4_new(10u32, 20u32, 30u32, 40u32), u32x4_new(1u32, 2u32, 3u32, 4u32)) != 300u64 { return 228 }

  let mut ubuf = tensor<u32>[6](0u32)
  u32x4_store(r16, ubuf.as_flat_mut(), 1usize)
  let uloaded = u32x4_load(ubuf.as_flat(), 1usize)
  if uloaded.v0 != r16.v0 || uloaded.v1 != r16.v1 || uloaded.v2 != r16.v2 || uloaded.v3 != r16.v3 { return 229 }

  0
}

// ============================================================================
// Test 3: I16x8 and U8x16 vector ops + extreme signed/unsigned values
// ============================================================================

#test
pub fn test_simd_i16x8_and_u8x16_ops() -> i32 {
  if SIMD_LANES_I16X8 != 8usize || SIMD_LANES_U8X16 != 16usize { return 301 }

  let i16_min: i16 = -32767i16 - 1i16
  let i16_max: i16 = 32767i16

  let z16 = i16x8_zero()
  if z16.v0 != 0i16 || z16.v7 != 0i16 { return 302 }
  let s16 = i16x8_splat(-1234i16)
  if s16.v0 != -1234i16 || s16.v4 != -1234i16 || s16.v7 != -1234i16 { return 303 }

  let a16 = i16x8_new(i16_min, i16_max, -100i16, 200i16, -300i16, 400i16, 0i16, -1i16)
  let b16 = i16x8_new(-1i16, 1i16, 50i16, -50i16, 300i16, -400i16, 17i16, -2i16)

  let mut buf16 = tensor<i16>[12](999i16)
  i16x8_store(a16, buf16.as_flat_mut(), 2usize)
  let l16 = i16x8_load(buf16.as_flat(), 2usize)
  if l16.v0 != i16_min || l16.v1 != i16_max || l16.v7 != -1i16 { return 304 }
  let f16 = buf16.as_flat()
  if f16.len < 12usize || f16[0] != 999i16 || f16[1] != 999i16 || f16[10] != 999i16 || f16[11] != 999i16 {
    return 305
  }

  let add16 = i16x8_add(a16, b16)
  if add16.v0 != i16_max || add16.v1 != i16_min || add16.v2 != -50i16 || add16.v3 != 150i16 || add16.v4 != 0i16 || add16.v5 != 0i16 || add16.v6 != 17i16 || add16.v7 != -3i16 {
    return 306
  }
  let sub16 = i16x8_sub(a16, b16)
  if sub16.v0 != wrapping_sub(i16_min, -1i16) || sub16.v1 != 32766i16 || sub16.v2 != -150i16 || sub16.v7 != 1i16 {
    return 307
  }
  let mul16 = i16x8_mul(i16x8_new(2i16, -3i16, 1000i16, 4i16, -5i16, 6i16, -7i16, 8i16), i16x8_new(10i16, 20i16, 100i16, -5i16, -6i16, 7i16, 8i16, -9i16))
  if mul16.v0 != 20i16 || mul16.v1 != -60i16 || mul16.v2 != wrapping_mul(1000i16, 100i16) || mul16.v7 != -72i16 {
    return 308
  }
  let fma16 = i16x8_fma(i16x8_splat(3i16), i16x8_new(1i16, -2i16, 3i16, -4i16, 5i16, -6i16, 7i16, -8i16), i16x8_splat(10i16))
  if fma16.v0 != 13i16 || fma16.v1 != 4i16 || fma16.v7 != -14i16 { return 309 }

  let min16 = i16x8_min(a16, b16)
  let max16 = i16x8_max(a16, b16)
  if min16.v0 != i16_min || min16.v1 != 1i16 || max16.v0 != -1i16 || max16.v1 != i16_max { return 310 }
  let cl16 = i16x8_clamp(a16, i16x8_splat(-50i16), i16x8_splat(50i16))
  if cl16.v0 != -50i16 || cl16.v1 != 50i16 || cl16.v6 != 0i16 || cl16.v7 != -1i16 { return 311 }

  // Widening i16x8_hsum and i16x8_dot on extreme i16::MIN must NOT overflow
  if i16x8_hsum(i16x8_splat(i16_min)) != -262144i32 { return 312 }
  if i16x8_hsum(i16x8_splat(i16_max)) != 262136i32 { return 313 }
  if i16x8_dot(i16x8_splat(i16_min), i16x8_splat(i16_min)) != 8589934592i64 { return 314 }
  if i16x8_dot(i16x8_splat(i16_min), i16x8_splat(i16_max)) != -8589672448i64 { return 315 }

  // --- U8x16 ---
  let z8 = u8x16_zero()
  if z8.v0 != 0u8 || z8.v15 != 0u8 { return 316 }
  let s8 = u8x16_splat(255u8)
  if s8.v0 != 255u8 || s8.v8 != 255u8 || s8.v15 != 255u8 { return 317 }

  let a8 = u8x16_new(0u8, 1u8, 2u8, 3u8, 10u8, 50u8, 100u8, 127u8, 128u8, 200u8, 250u8, 251u8, 252u8, 253u8, 254u8, 255u8)
  let b8 = u8x16_new(255u8, 10u8, 2u8, 1u8, 20u8, 25u8, 100u8, 128u8, 127u8, 100u8, 10u8, 5u8, 4u8, 3u8, 2u8, 1u8)

  let mut buf8 = tensor<u8>[20](77u8)
  u8x16_store(a8, buf8.as_flat_mut(), 2usize)
  let l8 = u8x16_load(buf8.as_flat(), 2usize)
  if l8.v0 != 0u8 || l8.v7 != 127u8 || l8.v8 != 128u8 || l8.v15 != 255u8 { return 318 }
  let f8 = buf8.as_flat()
  if f8.len < 20usize || f8[0] != 77u8 || f8[1] != 77u8 || f8[18] != 77u8 || f8[19] != 77u8 { return 319 }

  let add8 = u8x16_add(a8, b8)
  if add8.v0 != 255u8 || add8.v10 != 4u8 || add8.v15 != 0u8 { return 320 }
  let sub8 = u8x16_sub(a8, b8)
  if sub8.v0 != 1u8 || sub8.v1 != 247u8 || sub8.v2 != 0u8 || sub8.v15 != 254u8 { return 321 }
  let mul8 = u8x16_mul(a8, b8)
  if mul8.v0 != 0u8 || mul8.v1 != 10u8 || mul8.v4 != 200u8 || mul8.v15 != 255u8 { return 322 }
  let fma8 = u8x16_fma(u8x16_splat(10u8), u8x16_splat(25u8), u8x16_splat(10u8))
  if fma8.v0 != 4u8 || fma8.v15 != 4u8 { return 323 }

  let min8 = u8x16_min(a8, b8)
  let max8 = u8x16_max(a8, b8)
  if min8.v0 != 0u8 || max8.v0 != 255u8 || min8.v7 != 127u8 || max8.v7 != 128u8 { return 324 }
  let cl8 = u8x16_clamp(a8, u8x16_splat(20u8), u8x16_splat(200u8))
  if cl8.v0 != 20u8 || cl8.v5 != 50u8 || cl8.v15 != 200u8 { return 325 }

  let ad8 = u8x16_abs_diff(a8, b8)
  if ad8.v0 != 255u8 || ad8.v1 != 9u8 || ad8.v2 != 0u8 || ad8.v7 != 1u8 || ad8.v8 != 1u8 || ad8.v15 != 254u8 {
    return 326
  }
  if u8x16_hsum(s8) != 4080u32 { return 327 }
  if u8x16_sad(z8, s8) != 4080u32 || u8x16_sad(s8, z8) != 4080u32 { return 328 }
  if u8x16_dot(s8, s8) != 1040400u32 { return 329 }

  0
}

// ============================================================================
// Test 4: Slice batch kernels vs scalar refs across 0-len, odd tails & RFC 8439
// ============================================================================

fn verify_batch_at_len(n: usize, rng: &mut u64) -> i32 {
  let cap: usize = n + 4usize

  // 4A. sad_u8
  let mut au8 = tensor<u8>[cap](0u8)
  let mut bu8 = tensor<u8>[cap](0u8)
  let mut exp_sad: u64 = 0u64
  let mut af8 = au8.as_flat_mut()
  let mut bf8 = bu8.as_flat_mut()
  for i in 0usize..n {
    if i < af8.len && i < bf8.len {
      let r = sm64_next(rng)
      let x: u8 = (r & 255u64) as u8
      let y: u8 = ((r >> 8u64) & 255u64) as u8
      af8[i] = x
      bf8[i] = y
      let d: u64 = if x >= y { (x - y) as u64 } else { (y - x) as u64 }
      exp_sad = exp_sad + d
    }
  }
  let got_sad: u64 = sad_u8(au8.as_flat(), bu8.as_flat(), n)
  if got_sad != exp_sad { return 401 }

  // 4B. dot_i16 and saxpy_i16 (with canary guard preservation past n)
  let mut a16 = tensor<i16>[cap](0i16)
  let mut b16 = tensor<i16>[cap](0i16)
  let mut y16 = tensor<i16>[cap](-12345i16)
  let mut y16_ref = tensor<i16>[cap](-12345i16)
  let alpha16: i16 = -73i16
  let mut exp_dot16: i64 = 0i64
  let mut af16 = a16.as_flat_mut()
  let mut bf16 = b16.as_flat_mut()
  let mut yf16 = y16.as_flat_mut()
  let mut rf16 = y16_ref.as_flat_mut()
  for i in 0usize..n {
    if i < af16.len && i < bf16.len && i < yf16.len && i < rf16.len {
      let r = sm64_next(rng)
      let x: i16 = (r & 65535u64) as i16
      let y: i16 = ((r >> 16u64) & 65535u64) as i16
      af16[i] = x
      bf16[i] = y
      yf16[i] = y
      rf16[i] = wrapping_add(wrapping_mul(alpha16, x), y)
      exp_dot16 = exp_dot16 + (x as i64) * (y as i64)
    }
  }
  let got_dot16: i64 = dot_i16(a16.as_flat(), b16.as_flat(), n)
  if got_dot16 != exp_dot16 { return 402 }

  saxpy_i16(alpha16, a16.as_flat(), y16.as_flat_mut(), n)
  let yf16_chk = y16.as_flat()
  let rf16_chk = y16_ref.as_flat()
  for i in 0usize..cap {
    if i < yf16_chk.len && i < rf16_chk.len {
      if yf16_chk[i] != rf16_chk[i] { return 403 }
    }
  }

  // 4C. axpy_f32, dot_f32, clamp_f32
  let mut xf32 = tensor<f32>[cap](0.0f32)
  let mut yf32 = tensor<f32>[cap](-999.0f32)
  let mut yf32_ref = tensor<f32>[cap](-999.0f32)
  let mut cl32_out = tensor<f32>[cap](555.0f32)
  let alpha32: f32 = 1.375f32
  let mut exp_dot32: f64 = 0.0
  let mut xff32 = xf32.as_flat_mut()
  let mut yff32 = yf32.as_flat_mut()
  let mut rff32 = yf32_ref.as_flat_mut()
  for i in 0usize..n {
    if i < xff32.len && i < yff32.len && i < rff32.len {
      let r = sm64_next(rng)
      let qx: i32 = ((r & 255u64) as i32) - 128i32
      let qy: i32 = (((r >> 8u64) & 255u64) as i32) - 128i32
      let vx: f32 = (qx as f32) * 0.0625f32
      let vy: f32 = (qy as f32) * 0.0625f32
      xff32[i] = vx
      yff32[i] = vy
      rff32[i] = alpha32 * vx + vy
      exp_dot32 = exp_dot32 + (vx as f64) * (vy as f64)
    }
  }
  let got_dot32: f32 = dot_f32(xf32.as_flat(), yf32.as_flat(), n)
  let dot32_scale: f64 = if abs_f64(exp_dot32) > 1.0 { abs_f64(exp_dot32) } else { 1.0 }
  if abs_f64((got_dot32 as f64) - exp_dot32) > 1e-6 * dot32_scale { return 404 }

  axpy_f32(alpha32, xf32.as_flat(), yf32.as_flat_mut(), n)
  let yf32_chk = yf32.as_flat()
  let rf32_chk = yf32_ref.as_flat()
  for i in 0usize..cap {
    if i < yf32_chk.len && i < rf32_chk.len {
      if i < n {
        if abs_f32(yf32_chk[i] - rf32_chk[i]) > 1e-6f32 { return 405 }
      } else {
        if !f32_bit_eq(yf32_chk[i], -999.0f32) { return 406 }
      }
    }
  }

  clamp_f32(xf32.as_flat(), -2.5f32, 2.5f32, cl32_out.as_flat_mut(), n)
  let xf32_chk = xf32.as_flat()
  let cf32_chk = cl32_out.as_flat()
  for i in 0usize..cap {
    if i < xf32_chk.len && i < cf32_chk.len {
      if i < n {
        let mut ex: f32 = xf32_chk[i]
        if ex < -2.5f32 { ex = -2.5f32 }
        if ex > 2.5f32 { ex = 2.5f32 }
        if !f32_bit_eq(cf32_chk[i], ex) { return 407 }
      } else {
        if !f32_bit_eq(cf32_chk[i], 555.0f32) { return 408 }
      }
    }
  }

  // 4D. axpy_f64 and dot_f64
  let mut xf64 = tensor<f64>[cap](0.0)
  let mut yf64 = tensor<f64>[cap](-888.0)
  let mut yf64_ref = tensor<f64>[cap](-888.0)
  let alpha64: f64 = -2.625
  let mut exp_dot64: f64 = 0.0
  let mut xff64 = xf64.as_flat_mut()
  let mut yff64 = yf64.as_flat_mut()
  let mut rff64 = yf64_ref.as_flat_mut()
  for i in 0usize..n {
    if i < xff64.len && i < yff64.len && i < rff64.len {
      let r = sm64_next(rng)
      let qx: i32 = ((r & 511u64) as i32) - 256i32
      let qy: i32 = (((r >> 9u64) & 511u64) as i32) - 256i32
      let vx: f64 = (qx as f64) * 0.03125
      let vy: f64 = (qy as f64) * 0.03125
      xff64[i] = vx
      yff64[i] = vy
      rff64[i] = alpha64 * vx + vy
      exp_dot64 = exp_dot64 + vx * vy
    }
  }
  let got_dot64: f64 = dot_f64(xf64.as_flat(), yf64.as_flat(), n)
  let dot64_scale: f64 = if abs_f64(exp_dot64) > 1.0 { abs_f64(exp_dot64) } else { 1.0 }
  if abs_f64(got_dot64 - exp_dot64) > 1e-12 * dot64_scale { return 409 }

  axpy_f64(alpha64, xf64.as_flat(), yf64.as_flat_mut(), n)
  let yf64_chk = yf64.as_flat()
  let rf64_chk = yf64_ref.as_flat()
  for i in 0usize..cap {
    if i < yf64_chk.len && i < rf64_chk.len {
      if i < n {
        if abs_f64(yf64_chk[i] - rf64_chk[i]) > 1e-13 { return 410 }
      } else {
        if !f64_bit_eq(yf64_chk[i], -888.0) { return 411 }
      }
    }
  }

  // 4E. add_i32
  let mut ai32 = tensor<i32>[cap](0i32)
  let mut bi32 = tensor<i32>[cap](0i32)
  let mut di32 = tensor<i32>[cap](44444i32)
  let mut af32i = ai32.as_flat_mut()
  let mut bf32i = bi32.as_flat_mut()
  for i in 0usize..n {
    if i < af32i.len && i < bf32i.len {
      let r = sm64_next(rng)
      af32i[i] = (r & 4294967295u64) as i32
      bf32i[i] = (r >> 32u64) as i32
    }
  }
  add_i32(ai32.as_flat(), bi32.as_flat(), di32.as_flat_mut(), n)
  let af32_chk = ai32.as_flat()
  let bf32_chk = bi32.as_flat()
  let df32_chk = di32.as_flat()
  for i in 0usize..cap {
    if i < af32_chk.len && i < bf32_chk.len && i < df32_chk.len {
      if i < n {
        if df32_chk[i] != wrapping_add(af32_chk[i], bf32_chk[i]) { return 412 }
      } else {
        if df32_chk[i] != 44444i32 { return 413 }
      }
    }
  }

  // 4F. arx_quarter_round_u32 + arx_mix_rounds_u32 (K3 NEON closure)
  let mut qa = tensor<u32>[cap](0xaaaa0000u32)
  let mut qb = tensor<u32>[cap](0xbbbb0000u32)
  let mut qc = tensor<u32>[cap](0xcccc0000u32)
  let mut qd = tensor<u32>[cap](0xdddd0000u32)
  let mut ra = tensor<u32>[cap](0xaaaa0000u32)
  let mut rb = tensor<u32>[cap](0xbbbb0000u32)
  let mut rc = tensor<u32>[cap](0xcccc0000u32)
  let mut rd = tensor<u32>[cap](0xdddd0000u32)
  let mut qaf = qa.as_flat_mut(); let mut qbf = qb.as_flat_mut()
  let mut qcf = qc.as_flat_mut(); let mut qdf = qd.as_flat_mut()
  let mut raf = ra.as_flat_mut(); let mut rbf = rb.as_flat_mut()
  let mut rcf = rc.as_flat_mut(); let mut rdf = rd.as_flat_mut()
  for i in 0usize..n {
    if i < qaf.len && i < qbf.len && i < qcf.len && i < qdf.len && i < raf.len && i < rbf.len && i < rcf.len && i < rdf.len {
      let x0: u32 = (sm64_next(rng) & 4294967295u64) as u32
      let x1: u32 = (sm64_next(rng) & 4294967295u64) as u32
      let x2: u32 = (sm64_next(rng) & 4294967295u64) as u32
      let x3: u32 = (sm64_next(rng) & 4294967295u64) as u32
      qaf[i] = x0; qbf[i] = x1; qcf[i] = x2; qdf[i] = x3
      let mut s0: u32 = x0; let mut s1: u32 = x1; let mut s2: u32 = x2; let mut s3: u32 = x3
      for _r in 0usize..4usize {
        let (n0, n1, n2, n3) = scalar_arx_qr_step(s0, s1, s2, s3)
        s0 = n0; s1 = n1; s2 = n2; s3 = n3
      }
      raf[i] = s0; rbf[i] = s1; rcf[i] = s2; rdf[i] = s3
    }
  }
  arx_quarter_round_u32(qa.as_flat_mut(), qb.as_flat_mut(), qc.as_flat_mut(), qd.as_flat_mut(), n)
  arx_mix_rounds_u32(qa.as_flat_mut(), qb.as_flat_mut(), qc.as_flat_mut(), qd.as_flat_mut(), n, 3usize)
  let qaf2 = qa.as_flat(); let qbf2 = qb.as_flat(); let qcf2 = qc.as_flat(); let qdf2 = qd.as_flat()
  let raf2 = ra.as_flat(); let rbf2 = rb.as_flat(); let rcf2 = rc.as_flat(); let rdf2 = rd.as_flat()
  for i in 0usize..cap {
    if i < qaf2.len && i < raf2.len && i < qbf2.len && i < rbf2.len && i < qcf2.len && i < rcf2.len && i < qdf2.len && i < rdf2.len {
      if qaf2[i] != raf2[i] || qbf2[i] != rbf2[i] || qcf2[i] != rcf2[i] || qdf2[i] != rdf2[i] {
        return 414
      }
    }
  }

  0
}

#test
pub fn test_simd_batch_kernels_and_odd_tails() -> i32 {
  let mut rng: u64 = 0x51a7f00d12345678u64

  // Matrix covering 0-len, every odd/even alignment mod 16, and large >1K arrays
  let mut lens = tensor<usize>[18](0usize)
  let mut lf_init = lens.as_flat_mut()
  if lf_init.len >= 18usize {
    lf_init[0] = 0usize
    lf_init[1] = 1usize
    lf_init[2] = 2usize
    lf_init[3] = 3usize
    lf_init[4] = 4usize
    lf_init[5] = 5usize
    lf_init[6] = 7usize
    lf_init[7] = 8usize
    lf_init[8] = 9usize
    lf_init[9] = 15usize
    lf_init[10] = 16usize
    lf_init[11] = 17usize
    lf_init[12] = 31usize
    lf_init[13] = 32usize
    lf_init[14] = 33usize
    lf_init[15] = 65usize
    lf_init[16] = 257usize
    lf_init[17] = 1027usize
  }

  for idx in 0usize..18usize {
    let lf = lens.as_flat()
    if idx < lf.len {
      let rc = verify_batch_at_len(lf[idx], &mut rng)
      if rc != 0 { return rc }
    }
  }

  // Extreme signed/unsigned batch saturation tests
  let i16_min: i16 = -32767i16 - 1i16
  let mut ext_a16 = tensor<i16>[33](i16_min)
  let mut ext_b16 = tensor<i16>[33](i16_min)
  if dot_i16(ext_a16.as_flat(), ext_b16.as_flat(), 33usize) != 33i64 * 1073741824i64 {
    return 420
  }

  let mut ext_au8 = tensor<u8>[33](0u8)
  let mut ext_bu8 = tensor<u8>[33](255u8)
  if sad_u8(ext_au8.as_flat(), ext_bu8.as_flat(), 33usize) != 33u64 * 255u64 {
    return 421
  }
  if sad_u8(ext_bu8.as_flat(), ext_au8.as_flat(), 33usize) != 33u64 * 255u64 {
    return 422
  }

  // Non-dyadic f32/f64 accuracy checks (FMA contraction & vector reduction rounding)
  let nd_n: usize = 131usize
  let mut nd_x32 = tensor<f32>[nd_n](0.0f32)
  let mut nd_y32 = tensor<f32>[nd_n](0.0f32)
  let mut nd_y32_ref = tensor<f32>[nd_n](0.0f32)
  let mut nd_x64 = tensor<f64>[nd_n](0.0)
  let mut nd_y64 = tensor<f64>[nd_n](0.0)
  let mut nd_y64_ref = tensor<f64>[nd_n](0.0)
  let nd_a32: f32 = 0.3f32
  let nd_a64: f64 = 0.3
  let mut nd_exp_d32: f64 = 0.0
  let mut nd_exp_d64: f64 = 0.0
  let mut nx32f = nd_x32.as_flat_mut(); let mut ny32f = nd_y32.as_flat_mut(); let mut nr32f = nd_y32_ref.as_flat_mut()
  let mut nx64f = nd_x64.as_flat_mut(); let mut ny64f = nd_y64.as_flat_mut(); let mut nr64f = nd_y64_ref.as_flat_mut()
  for i in 0usize..nd_n {
    if i < nx32f.len && i < ny32f.len && i < nr32f.len && i < nx64f.len && i < ny64f.len && i < nr64f.len {
      let s: i32 = ((i as i32) % 19i32) - 9i32
      let t: i32 = (((i * 7usize) as i32) % 23i32) - 11i32
      let fx32: f32 = (s as f32) * 0.1f32 + 0.03f32
      let fy32: f32 = (t as f32) * 0.07f32 - 0.01f32
      nx32f[i] = fx32; ny32f[i] = fy32; nr32f[i] = nd_a32 * fx32 + fy32
      nd_exp_d32 = nd_exp_d32 + (fx32 as f64) * (fy32 as f64)
      let fx64: f64 = (s as f64) * 0.1 + 0.03
      let fy64: f64 = (t as f64) * 0.07 - 0.01
      nx64f[i] = fx64; ny64f[i] = fy64; nr64f[i] = nd_a64 * fx64 + fy64
      nd_exp_d64 = nd_exp_d64 + fx64 * fy64
    }
  }
  let nd_got_d32: f32 = dot_f32(nd_x32.as_flat(), nd_y32.as_flat(), nd_n)
  let nd_s32: f64 = if abs_f64(nd_exp_d32) > 1.0 { abs_f64(nd_exp_d32) } else { 1.0 }
  if abs_f64((nd_got_d32 as f64) - nd_exp_d32) > 1e-6 * nd_s32 { return 424 }
  let nd_got_d64: f64 = dot_f64(nd_x64.as_flat(), nd_y64.as_flat(), nd_n)
  let nd_s64: f64 = if abs_f64(nd_exp_d64) > 1.0 { abs_f64(nd_exp_d64) } else { 1.0 }
  if abs_f64(nd_got_d64 - nd_exp_d64) > 1e-12 * nd_s64 { return 425 }
  axpy_f32(nd_a32, nd_x32.as_flat(), nd_y32.as_flat_mut(), nd_n)
  axpy_f64(nd_a64, nd_x64.as_flat(), nd_y64.as_flat_mut(), nd_n)
  let ny32c = nd_y32.as_flat(); let nr32c = nd_y32_ref.as_flat()
  let ny64c = nd_y64.as_flat(); let nr64c = nd_y64_ref.as_flat()
  for i in 0usize..nd_n {
    if i < ny32c.len && i < nr32c.len && abs_f32(ny32c[i] - nr32c[i]) > 1e-6f32 { return 426 }
    if i < ny64c.len && i < nr64c.len && abs_f64(ny64c[i] - nr64c[i]) > 1e-13 { return 427 }
  }

  // Official IETF RFC 8439 Section 2.1.1 ChaCha20 quarter-round test vector across 9 lanes
  let mut va = tensor<u32>[9](0x11111111u32)
  let mut vb = tensor<u32>[9](0x01020304u32)
  let mut vc = tensor<u32>[9](0x9b8d6f43u32)
  let mut vd = tensor<u32>[9](0x01234567u32)
  // 0 rounds must be a strict no-op
  arx_mix_rounds_u32(va.as_flat_mut(), vb.as_flat_mut(), vc.as_flat_mut(), vd.as_flat_mut(), 9usize, 0usize)
  if va.as_flat().len < 1usize || va.as_flat()[0] != 0x11111111u32 { return 428 }
  arx_quarter_round_u32(va.as_flat_mut(), vb.as_flat_mut(), vc.as_flat_mut(), vd.as_flat_mut(), 9usize)
  let vaf = va.as_flat(); let vbf = vb.as_flat(); let vcf = vc.as_flat(); let vdf = vd.as_flat()
  for i in 0usize..9usize {
    if i < vaf.len && i < vbf.len && i < vcf.len && i < vdf.len {
      if vaf[i] != 0xea2a92f4u32 || vbf[i] != 0xcb1cf8ceu32 || vcf[i] != 0x4581472eu32 || vdf[i] != 0x5881c4bbu32 {
        return 423
      }
    }
  }

  0
}

// ============================================================================
// Test 5: Fail-closed contract checks (OOB, wraparound, short slices, inverted bounds)
// ============================================================================

#test
pub fn test_simd_fail_closed_contracts_and_bounds() -> i32 {
  let umax: usize = 18446744073709551615usize

  // 5A. F64x2 checked load/store boundaries and wraparound
  let mut empty64 = tensor<f64>[0](0.0)
  let mut short64 = tensor<f64>[1](1.5)
  let mut exact64 = tensor<f64>[2](3.25)
  let mut out64 = f64x2_splat(-9.0)
  if f64x2_load_checked(empty64.as_flat(), 0usize, &mut out64) { return 501 }
  if f64x2_load_checked(short64.as_flat(), 0usize, &mut out64) { return 502 }
  if f64x2_load_checked(exact64.as_flat(), 1usize, &mut out64) { return 503 }
  if f64x2_load_checked(exact64.as_flat(), umax, &mut out64) { return 504 }
  if f64x2_load_checked(exact64.as_flat(), umax - 1usize, &mut out64) { return 505 }
  if !f64_bit_eq(out64.v0, -9.0) || !f64_bit_eq(out64.v1, -9.0) { return 506 }
  if !f64x2_load_checked(exact64.as_flat(), 0usize, &mut out64) { return 507 }
  if !f64_bit_eq(out64.v0, 3.25) || !f64_bit_eq(out64.v1, 3.25) { return 508 }
  if f64x2_store_checked(out64, short64.as_flat_mut(), 0usize) { return 509 }
  if f64x2_store_checked(out64, exact64.as_flat_mut(), 1usize) { return 510 }
  if f64x2_store_checked(out64, exact64.as_flat_mut(), umax) { return 511 }

  // 5B. F32x4, I32x4, U32x4, I16x8, U8x16 checked load/store boundaries and wraparound
  let mut s32 = tensor<f32>[3](1.0f32)
  let mut e32 = tensor<f32>[4](2.0f32)
  let mut v32 = f32x4_splat(-5.0f32)
  if f32x4_load_checked(s32.as_flat(), 0usize, &mut v32) { return 512 }
  if f32x4_load_checked(e32.as_flat(), 1usize, &mut v32) { return 513 }
  if f32x4_load_checked(e32.as_flat(), umax - 2usize, &mut v32) { return 514 }
  if !f32_bit_eq(v32.v0, -5.0f32) { return 515 }
  if f32x4_store_checked(v32, e32.as_flat_mut(), 1usize) { return 516 }
  if !f32x4_load_checked(e32.as_flat(), 0usize, &mut v32) { return 517 }
  if !f32x4_store_checked(f32x4_splat(7.0f32), e32.as_flat_mut(), 0usize) { return 518 }

  let mut si32 = tensor<i32>[3](1i32)
  let mut vi32 = i32x4_splat(99i32)
  if i32x4_load_checked(si32.as_flat(), 0usize, &mut vi32) { return 519 }
  if i32x4_store_checked(vi32, si32.as_flat_mut(), 0usize) { return 520 }
  if i32x4_load_checked(si32.as_flat(), umax, &mut vi32) { return 521 }

  let mut su32 = tensor<u32>[3](1u32)
  let mut vu32 = u32x4_splat(99u32)
  if u32x4_load_checked(su32.as_flat(), 0usize, &mut vu32) { return 522 }
  if u32x4_store_checked(vu32, su32.as_flat_mut(), umax - 3usize) { return 523 }

  let mut si16 = tensor<i16>[7](1i16)
  let mut ei16 = tensor<i16>[8](4i16)
  let mut vi16 = i16x8_splat(-11i16)
  if i16x8_load_checked(si16.as_flat(), 0usize, &mut vi16) { return 524 }
  if i16x8_load_checked(ei16.as_flat(), 1usize, &mut vi16) { return 525 }
  if i16x8_load_checked(ei16.as_flat(), umax - 5usize, &mut vi16) { return 526 }
  if vi16.v0 != -11i16 { return 527 }
  if !i16x8_load_checked(ei16.as_flat(), 0usize, &mut vi16) { return 528 }
  if i16x8_store_checked(vi16, ei16.as_flat_mut(), 1usize) { return 529 }

  let mut su8 = tensor<u8>[15](1u8)
  let mut eu8 = tensor<u8>[16](9u8)
  let mut vu8 = u8x16_splat(42u8)
  if u8x16_load_checked(su8.as_flat(), 0usize, &mut vu8) { return 530 }
  if u8x16_load_checked(eu8.as_flat(), 1usize, &mut vu8) { return 531 }
  if u8x16_load_checked(eu8.as_flat(), umax - 10usize, &mut vu8) { return 532 }
  if vu8.v0 != 42u8 { return 533 }
  if !u8x16_load_checked(eu8.as_flat(), 0usize, &mut vu8) { return 534 }
  if u8x16_store_checked(vu8, eu8.as_flat_mut(), 1usize) { return 535 }

  // 5C. Batch kernel checked wrappers reject length mismatches without mutating outputs
  let mut sad_out: u64 = 123456u64
  if sad_u8_checked(su8.as_flat(), eu8.as_flat(), 16usize, &mut sad_out) { return 536 }
  if sad_out != 123456u64 { return 537 }
  if !sad_u8_checked(su8.as_flat(), eu8.as_flat(), 15usize, &mut sad_out) { return 538 }
  if sad_out != 15u64 * 8u64 { return 539 }

  let mut dot16_out: i64 = -77777i64
  if dot_i16_checked(si16.as_flat(), ei16.as_flat(), 8usize, &mut dot16_out) { return 540 }
  if dot16_out != -77777i64 { return 541 }
  if !dot_i16_checked(si16.as_flat(), ei16.as_flat(), 7usize, &mut dot16_out) { return 542 }
  if dot16_out != 28i64 { return 543 }

  if saxpy_i16_checked(2i16, ei16.as_flat(), si16.as_flat_mut(), 8usize) { return 544 }
  if si16.as_flat().len < 1usize || si16.as_flat()[0] != 1i16 { return 545 }

  if axpy_f32_checked(2.0f32, e32.as_flat(), s32.as_flat_mut(), 4usize) { return 546 }
  if s32.as_flat().len < 1usize || !f32_bit_eq(s32.as_flat()[0], 1.0f32) { return 547 }

  let mut dot32_out: f32 = -55.0f32
  if dot_f32_checked(e32.as_flat(), s32.as_flat(), 4usize, &mut dot32_out) { return 548 }
  if !f32_bit_eq(dot32_out, -55.0f32) { return 549 }

  if axpy_f64_checked(2.0, exact64.as_flat(), short64.as_flat_mut(), 2usize) { return 550 }
  if short64.as_flat().len < 1usize || !f64_bit_eq(short64.as_flat()[0], 1.5) { return 551 }

  let mut dot64_out: f64 = -88.0
  if dot_f64_checked(exact64.as_flat(), short64.as_flat(), 2usize, &mut dot64_out) { return 552 }
  if !f64_bit_eq(dot64_out, -88.0) { return 553 }

  let mut dst32 = tensor<i32>[2](333i32)
  if add_i32_checked(si32.as_flat(), si32.as_flat(), dst32.as_flat_mut(), 3usize) { return 554 }
  if dst32.as_flat().len < 1usize || dst32.as_flat()[0] != 333i32 { return 555 }

  // Inverted clamp bounds lo > hi and NaN bounds rejected fail-closed
  let nan32: f32 = bitcast_u32_f32(0x7fc00000u32)
  let mut cl_dst = tensor<f32>[4](-444.0f32)
  if clamp_f32_checked(e32.as_flat(), 5.0f32, 1.0f32, cl_dst.as_flat_mut(), 4usize) { return 556 }
  if clamp_f32_checked(e32.as_flat(), nan32, 1.0f32, cl_dst.as_flat_mut(), 4usize) { return 561 }
  if clamp_f32_checked(e32.as_flat(), 1.0f32, nan32, cl_dst.as_flat_mut(), 4usize) { return 562 }
  if clamp_f32_checked(e32.as_flat(), 1.0f32, 5.0f32, s32.as_flat_mut(), 4usize) { return 557 }
  if cl_dst.as_flat().len < 1usize || !f32_bit_eq(cl_dst.as_flat()[0], -444.0f32) { return 558 }

  // 0-len checked calls on empty slices must succeed cleanly and return zero
  let mut empty_u8 = tensor<u8>[0](0u8)
  let mut empty_f32 = tensor<f32>[0](0.0f32)
  if !sad_u8_checked(empty_u8.as_flat(), empty_u8.as_flat(), 0usize, &mut sad_out) || sad_out != 0u64 { return 563 }
  if !dot_f32_checked(empty_f32.as_flat(), empty_f32.as_flat(), 0usize, &mut dot32_out) || !f32_bit_eq(dot32_out, 0.0f32) {
    return 564
  }
  let mut empty64_y = tensor<f64>[0](0.0)
  if !axpy_f64_checked(1.0, empty64.as_flat(), empty64_y.as_flat_mut(), 0usize) { return 565 }

  let mut q_a = tensor<u32>[4](1u32)
  let mut q_b = tensor<u32>[4](2u32)
  let mut q_c = tensor<u32>[4](3u32)
  let mut q_short = tensor<u32>[3](4u32)
  if arx_quarter_round_u32_checked(q_a.as_flat_mut(), q_b.as_flat_mut(), q_c.as_flat_mut(), q_short.as_flat_mut(), 4usize) {
    return 559
  }
  if arx_mix_rounds_u32_checked(q_a.as_flat_mut(), q_b.as_flat_mut(), q_c.as_flat_mut(), q_short.as_flat_mut(), 4usize, 2usize) {
    return 560
  }

  0
}

pub fn main() -> i32 {
  let r1 = test_simd_f64x2_and_f32x4_ops()
  if r1 != 0 {
    println("FAIL test_simd_f64x2_and_f32x4_ops: code={r1}")
    return r1
  }
  println("PASS test_simd_f64x2_and_f32x4_ops")

  let r2 = test_simd_i32x4_and_u32x4_ops()
  if r2 != 0 {
    println("FAIL test_simd_i32x4_and_u32x4_ops: code={r2}")
    return r2
  }
  println("PASS test_simd_i32x4_and_u32x4_ops")

  let r3 = test_simd_i16x8_and_u8x16_ops()
  if r3 != 0 {
    println("FAIL test_simd_i16x8_and_u8x16_ops: code={r3}")
    return r3
  }
  println("PASS test_simd_i16x8_and_u8x16_ops")

  let r4 = test_simd_batch_kernels_and_odd_tails()
  if r4 != 0 {
    println("FAIL test_simd_batch_kernels_and_odd_tails: code={r4}")
    return r4
  }
  println("PASS test_simd_batch_kernels_and_odd_tails")

  let r5 = test_simd_fail_closed_contracts_and_bounds()
  if r5 != 0 {
    println("FAIL test_simd_fail_closed_contracts_and_bounds: code={r5}")
    return r5
  }
  println("PASS test_simd_fail_closed_contracts_and_bounds")

  println("ALL STD/SIMD TESTS PASSED")
  0
}
