// std/simd.ph: Pure safe Phase portable fixed-width 128-bit SIMD library (Google Highway pattern).
// Unified Ultra-Core v2.0 Step 7 / Layer 3 Level 1 Verified Metal Assembly:
//   - Zero unsafe, zero raw asm!, zero extern "C", zero unproven phasec verify contracts.
//   - Fixed-width 128-bit portable vector structs:
//       F64x2 (2 x f64), F32x4 (4 x f32), I32x4 (4 x i32), U32x4 (4 x u32),
//       I16x8 (8 x i16), U8x16 (16 x u8).
//   - Complete Highway-style operations per vector type:
//       new, splat, zero, load, store, load_checked, store_checked,
//       add, sub, mul, fma, min, max, clamp, hsum, dot
//       (+ abs_diff/sad for U8x16, xor/and/or/rotl for U32x4).
//   - Verified requires-contracted slice batch kernels with 0 checked BCE in hot loops:
//       sad_u8, dot_i16, axpy_f32, saxpy_i16, dot_f32, axpy_f64,
//       dot_f64, add_i32, clamp_f32, arx_quarter_round_u32, arx_mix_rounds_u32
//     plus fail-closed *_checked wrappers for untrusted slice lengths.
//
// Integer vector arithmetic (add, sub, mul, fma) uses deterministic wrapping two's-complement
// lane semantics matching hardware SIMD ISA instructions (NEON/AVX2/WASM SIMD128).
// Widening integer reductions (hsum, dot, sad) use wider accumulators (u32/i32/i64/u64) to avoid
// lane overflow (u8x16/i16x8 hsum/dot/sad and i32x4/u32x4 hsum are exact for all inputs;
// i32x4_dot/u32x4_dot use wrapping 64-bit accumulation when the 4-lane sum exceeds 64 bits).

pub const SIMD_LANES_F64X2: usize = 2usize
pub const SIMD_LANES_F32X4: usize = 4usize
pub const SIMD_LANES_I32X4: usize = 4usize
pub const SIMD_LANES_U32X4: usize = 4usize
pub const SIMD_LANES_I16X8: usize = 8usize
pub const SIMD_LANES_U8X16: usize = 16usize

// ============================================================================
// 1. F64x2: 2-Lane 128-Bit IEEE-754 f64 Vector
// ============================================================================

pub struct F64x2 {
  pub v0: f64,
  pub v1: f64,
}

pub fn f64x2_new(v0: f64, v1: f64) -> F64x2 {
  F64x2(v0, v1)
}

pub fn f64x2_splat(x: f64) -> F64x2 {
  F64x2(x, x)
}

pub fn f64x2_zero() -> F64x2 {
  F64x2(0.0, 0.0)
}

pub fn f64x2_load(src: &[f64], off: usize) -> F64x2
  requires src.len() >= off + 2usize
{
  let mut v0: f64 = 0.0
  let mut v1: f64 = 0.0
  for k in 0usize..2usize {
    let x: f64 = src[off + k]
    if k == 0usize { v0 = x } else { v1 = x }
  }
  F64x2(v0, v1)
}

pub fn f64x2_store(v: F64x2, dst: &mut [f64], off: usize)
  requires dst.len() >= off + 2usize
{
  for k in 0usize..2usize {
    let x: f64 = if k == 0usize { v.v0 } else { v.v1 }
    dst[off + k] = x
  }
}

pub fn f64x2_load_checked(src: &[f64], off: usize, out: &mut F64x2) -> bool {
  if src.len() >= 2usize && off <= src.len() - 2usize && src.len() >= off + 2usize {
    *out = f64x2_load(src, off)
    return true
  }
  false
}

pub fn f64x2_store_checked(v: F64x2, dst: &mut [f64], off: usize) -> bool {
  if dst.len() >= 2usize && off <= dst.len() - 2usize && dst.len() >= off + 2usize {
    f64x2_store(v, dst, off)
    return true
  }
  false
}

pub fn f64x2_add(a: F64x2, b: F64x2) -> F64x2 {
  F64x2(a.v0 + b.v0, a.v1 + b.v1)
}

pub fn f64x2_sub(a: F64x2, b: F64x2) -> F64x2 {
  F64x2(a.v0 - b.v0, a.v1 - b.v1)
}

pub fn f64x2_mul(a: F64x2, b: F64x2) -> F64x2 {
  F64x2(a.v0 * b.v0, a.v1 * b.v1)
}

#fast_math
pub fn f64x2_fma(a: F64x2, b: F64x2, c: F64x2) -> F64x2 {
  F64x2(a.v0 * b.v0 + c.v0, a.v1 * b.v1 + c.v1)
}

pub fn f64x2_min(a: F64x2, b: F64x2) -> F64x2 {
  F64x2(min(a.v0, b.v0), min(a.v1, b.v1))
}

pub fn f64x2_max(a: F64x2, b: F64x2) -> F64x2 {
  F64x2(max(a.v0, b.v0), max(a.v1, b.v1))
}

pub fn f64x2_clamp(x: F64x2, lo: F64x2, hi: F64x2) -> F64x2 {
  f64x2_min(f64x2_max(x, lo), hi)
}

pub fn f64x2_hsum(v: F64x2) -> f64 {
  v.v0 + v.v1
}

pub fn f64x2_dot(a: F64x2, b: F64x2) -> f64 {
  a.v0 * b.v0 + a.v1 * b.v1
}

// ============================================================================
// 2. F32x4: 4-Lane 128-Bit IEEE-754 f32 Vector
// ============================================================================

pub struct F32x4 {
  pub v0: f32,
  pub v1: f32,
  pub v2: f32,
  pub v3: f32,
}

pub fn f32x4_new(v0: f32, v1: f32, v2: f32, v3: f32) -> F32x4 {
  F32x4(v0, v1, v2, v3)
}

pub fn f32x4_splat(x: f32) -> F32x4 {
  F32x4(x, x, x, x)
}

pub fn f32x4_zero() -> F32x4 {
  F32x4(0.0f32, 0.0f32, 0.0f32, 0.0f32)
}

pub fn f32x4_load(src: &[f32], off: usize) -> F32x4
  requires src.len() >= off + 4usize
{
  let mut v0: f32 = 0.0f32
  let mut v1: f32 = 0.0f32
  let mut v2: f32 = 0.0f32
  let mut v3: f32 = 0.0f32
  for k in 0usize..4usize {
    let x: f32 = src[off + k]
    if k == 0usize { v0 = x }
    else if k == 1usize { v1 = x }
    else if k == 2usize { v2 = x }
    else { v3 = x }
  }
  F32x4(v0, v1, v2, v3)
}

pub fn f32x4_store(v: F32x4, dst: &mut [f32], off: usize)
  requires dst.len() >= off + 4usize
{
  for k in 0usize..4usize {
    let x: f32 = if k == 0usize { v.v0 }
      else if k == 1usize { v.v1 }
      else if k == 2usize { v.v2 }
      else { v.v3 }
    dst[off + k] = x
  }
}

pub fn f32x4_load_checked(src: &[f32], off: usize, out: &mut F32x4) -> bool {
  if src.len() >= 4usize && off <= src.len() - 4usize && src.len() >= off + 4usize {
    *out = f32x4_load(src, off)
    return true
  }
  false
}

pub fn f32x4_store_checked(v: F32x4, dst: &mut [f32], off: usize) -> bool {
  if dst.len() >= 4usize && off <= dst.len() - 4usize && dst.len() >= off + 4usize {
    f32x4_store(v, dst, off)
    return true
  }
  false
}

pub fn f32x4_add(a: F32x4, b: F32x4) -> F32x4 {
  F32x4(a.v0 + b.v0, a.v1 + b.v1, a.v2 + b.v2, a.v3 + b.v3)
}

pub fn f32x4_sub(a: F32x4, b: F32x4) -> F32x4 {
  F32x4(a.v0 - b.v0, a.v1 - b.v1, a.v2 - b.v2, a.v3 - b.v3)
}

pub fn f32x4_mul(a: F32x4, b: F32x4) -> F32x4 {
  F32x4(a.v0 * b.v0, a.v1 * b.v1, a.v2 * b.v2, a.v3 * b.v3)
}

#fast_math
pub fn f32x4_fma(a: F32x4, b: F32x4, c: F32x4) -> F32x4 {
  F32x4(
    a.v0 * b.v0 + c.v0,
    a.v1 * b.v1 + c.v1,
    a.v2 * b.v2 + c.v2,
    a.v3 * b.v3 + c.v3,
  )
}

pub fn f32x4_min(a: F32x4, b: F32x4) -> F32x4 {
  F32x4(min(a.v0, b.v0), min(a.v1, b.v1), min(a.v2, b.v2), min(a.v3, b.v3))
}

pub fn f32x4_max(a: F32x4, b: F32x4) -> F32x4 {
  F32x4(max(a.v0, b.v0), max(a.v1, b.v1), max(a.v2, b.v2), max(a.v3, b.v3))
}

pub fn f32x4_clamp(x: F32x4, lo: F32x4, hi: F32x4) -> F32x4 {
  f32x4_min(f32x4_max(x, lo), hi)
}

pub fn f32x4_hsum(v: F32x4) -> f32 {
  (v.v0 + v.v1) + (v.v2 + v.v3)
}

pub fn f32x4_dot(a: F32x4, b: F32x4) -> f32 {
  (a.v0 * b.v0 + a.v1 * b.v1) + (a.v2 * b.v2 + a.v3 * b.v3)
}

// ============================================================================
// 3. I32x4: 4-Lane 128-Bit Signed i32 Vector
// ============================================================================

pub struct I32x4 {
  pub v0: i32,
  pub v1: i32,
  pub v2: i32,
  pub v3: i32,
}

pub fn i32x4_new(v0: i32, v1: i32, v2: i32, v3: i32) -> I32x4 {
  I32x4(v0, v1, v2, v3)
}

pub fn i32x4_splat(x: i32) -> I32x4 {
  I32x4(x, x, x, x)
}

pub fn i32x4_zero() -> I32x4 {
  I32x4(0i32, 0i32, 0i32, 0i32)
}

pub fn i32x4_load(src: &[i32], off: usize) -> I32x4
  requires src.len() >= off + 4usize
{
  let mut v0: i32 = 0i32
  let mut v1: i32 = 0i32
  let mut v2: i32 = 0i32
  let mut v3: i32 = 0i32
  for k in 0usize..4usize {
    let x: i32 = src[off + k]
    if k == 0usize { v0 = x }
    else if k == 1usize { v1 = x }
    else if k == 2usize { v2 = x }
    else { v3 = x }
  }
  I32x4(v0, v1, v2, v3)
}

pub fn i32x4_store(v: I32x4, dst: &mut [i32], off: usize)
  requires dst.len() >= off + 4usize
{
  for k in 0usize..4usize {
    let x: i32 = if k == 0usize { v.v0 }
      else if k == 1usize { v.v1 }
      else if k == 2usize { v.v2 }
      else { v.v3 }
    dst[off + k] = x
  }
}

pub fn i32x4_load_checked(src: &[i32], off: usize, out: &mut I32x4) -> bool {
  if src.len() >= 4usize && off <= src.len() - 4usize && src.len() >= off + 4usize {
    *out = i32x4_load(src, off)
    return true
  }
  false
}

pub fn i32x4_store_checked(v: I32x4, dst: &mut [i32], off: usize) -> bool {
  if dst.len() >= 4usize && off <= dst.len() - 4usize && dst.len() >= off + 4usize {
    i32x4_store(v, dst, off)
    return true
  }
  false
}

pub fn i32x4_add(a: I32x4, b: I32x4) -> I32x4 {
  I32x4(
    wrapping_add(a.v0, b.v0),
    wrapping_add(a.v1, b.v1),
    wrapping_add(a.v2, b.v2),
    wrapping_add(a.v3, b.v3),
  )
}

pub fn i32x4_sub(a: I32x4, b: I32x4) -> I32x4 {
  I32x4(
    wrapping_sub(a.v0, b.v0),
    wrapping_sub(a.v1, b.v1),
    wrapping_sub(a.v2, b.v2),
    wrapping_sub(a.v3, b.v3),
  )
}

pub fn i32x4_mul(a: I32x4, b: I32x4) -> I32x4 {
  I32x4(
    wrapping_mul(a.v0, b.v0),
    wrapping_mul(a.v1, b.v1),
    wrapping_mul(a.v2, b.v2),
    wrapping_mul(a.v3, b.v3),
  )
}

pub fn i32x4_fma(a: I32x4, b: I32x4, c: I32x4) -> I32x4 {
  I32x4(
    wrapping_add(wrapping_mul(a.v0, b.v0), c.v0),
    wrapping_add(wrapping_mul(a.v1, b.v1), c.v1),
    wrapping_add(wrapping_mul(a.v2, b.v2), c.v2),
    wrapping_add(wrapping_mul(a.v3, b.v3), c.v3),
  )
}

pub fn i32x4_min(a: I32x4, b: I32x4) -> I32x4 {
  I32x4(min(a.v0, b.v0), min(a.v1, b.v1), min(a.v2, b.v2), min(a.v3, b.v3))
}

pub fn i32x4_max(a: I32x4, b: I32x4) -> I32x4 {
  I32x4(max(a.v0, b.v0), max(a.v1, b.v1), max(a.v2, b.v2), max(a.v3, b.v3))
}

pub fn i32x4_clamp(x: I32x4, lo: I32x4, hi: I32x4) -> I32x4 {
  i32x4_min(i32x4_max(x, lo), hi)
}

pub fn i32x4_hsum(v: I32x4) -> i64 {
  wrapping_add(
    wrapping_add(v.v0 as i64, v.v1 as i64),
    wrapping_add(v.v2 as i64, v.v3 as i64),
  )
}

pub fn i32x4_dot(a: I32x4, b: I32x4) -> i64 {
  let p0: i64 = wrapping_mul(a.v0 as i64, b.v0 as i64)
  let p1: i64 = wrapping_mul(a.v1 as i64, b.v1 as i64)
  let p2: i64 = wrapping_mul(a.v2 as i64, b.v2 as i64)
  let p3: i64 = wrapping_mul(a.v3 as i64, b.v3 as i64)
  wrapping_add(wrapping_add(p0, p1), wrapping_add(p2, p3))
}

// ============================================================================
// 4. U32x4: 4-Lane 128-Bit Unsigned u32 Vector (ARX / Bitwise / Hashing)
// ============================================================================

pub struct U32x4 {
  pub v0: u32,
  pub v1: u32,
  pub v2: u32,
  pub v3: u32,
}

pub fn u32x4_new(v0: u32, v1: u32, v2: u32, v3: u32) -> U32x4 {
  U32x4(v0, v1, v2, v3)
}

pub fn u32x4_splat(x: u32) -> U32x4 {
  U32x4(x, x, x, x)
}

pub fn u32x4_zero() -> U32x4 {
  U32x4(0u32, 0u32, 0u32, 0u32)
}

pub fn u32x4_load(src: &[u32], off: usize) -> U32x4
  requires src.len() >= off + 4usize
{
  let mut v0: u32 = 0u32
  let mut v1: u32 = 0u32
  let mut v2: u32 = 0u32
  let mut v3: u32 = 0u32
  for k in 0usize..4usize {
    let x: u32 = src[off + k]
    if k == 0usize { v0 = x }
    else if k == 1usize { v1 = x }
    else if k == 2usize { v2 = x }
    else { v3 = x }
  }
  U32x4(v0, v1, v2, v3)
}

pub fn u32x4_store(v: U32x4, dst: &mut [u32], off: usize)
  requires dst.len() >= off + 4usize
{
  for k in 0usize..4usize {
    let x: u32 = if k == 0usize { v.v0 }
      else if k == 1usize { v.v1 }
      else if k == 2usize { v.v2 }
      else { v.v3 }
    dst[off + k] = x
  }
}

pub fn u32x4_load_checked(src: &[u32], off: usize, out: &mut U32x4) -> bool {
  if src.len() >= 4usize && off <= src.len() - 4usize && src.len() >= off + 4usize {
    *out = u32x4_load(src, off)
    return true
  }
  false
}

pub fn u32x4_store_checked(v: U32x4, dst: &mut [u32], off: usize) -> bool {
  if dst.len() >= 4usize && off <= dst.len() - 4usize && dst.len() >= off + 4usize {
    u32x4_store(v, dst, off)
    return true
  }
  false
}

pub fn u32x4_add(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(
    wrapping_add(a.v0, b.v0),
    wrapping_add(a.v1, b.v1),
    wrapping_add(a.v2, b.v2),
    wrapping_add(a.v3, b.v3),
  )
}

pub fn u32x4_sub(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(
    wrapping_sub(a.v0, b.v0),
    wrapping_sub(a.v1, b.v1),
    wrapping_sub(a.v2, b.v2),
    wrapping_sub(a.v3, b.v3),
  )
}

pub fn u32x4_mul(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(
    wrapping_mul(a.v0, b.v0),
    wrapping_mul(a.v1, b.v1),
    wrapping_mul(a.v2, b.v2),
    wrapping_mul(a.v3, b.v3),
  )
}

pub fn u32x4_fma(a: U32x4, b: U32x4, c: U32x4) -> U32x4 {
  U32x4(
    wrapping_add(wrapping_mul(a.v0, b.v0), c.v0),
    wrapping_add(wrapping_mul(a.v1, b.v1), c.v1),
    wrapping_add(wrapping_mul(a.v2, b.v2), c.v2),
    wrapping_add(wrapping_mul(a.v3, b.v3), c.v3),
  )
}

pub fn u32x4_min(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(min(a.v0, b.v0), min(a.v1, b.v1), min(a.v2, b.v2), min(a.v3, b.v3))
}

pub fn u32x4_max(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(max(a.v0, b.v0), max(a.v1, b.v1), max(a.v2, b.v2), max(a.v3, b.v3))
}

pub fn u32x4_clamp(x: U32x4, lo: U32x4, hi: U32x4) -> U32x4 {
  u32x4_min(u32x4_max(x, lo), hi)
}

pub fn u32x4_xor(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(a.v0 ^ b.v0, a.v1 ^ b.v1, a.v2 ^ b.v2, a.v3 ^ b.v3)
}

pub fn u32x4_and(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(a.v0 & b.v0, a.v1 & b.v1, a.v2 & b.v2, a.v3 & b.v3)
}

pub fn u32x4_or(a: U32x4, b: U32x4) -> U32x4 {
  U32x4(a.v0 | b.v0, a.v1 | b.v1, a.v2 | b.v2, a.v3 | b.v3)
}

pub fn u32x4_rotl(v: U32x4, k: u32) -> U32x4 {
  let sh: u32 = k & 31u32
  U32x4(
    rotl32(v.v0, sh),
    rotl32(v.v1, sh),
    rotl32(v.v2, sh),
    rotl32(v.v3, sh),
  )
}

pub fn u32x4_hsum(v: U32x4) -> u64 {
  wrapping_add(
    wrapping_add(v.v0 as u64, v.v1 as u64),
    wrapping_add(v.v2 as u64, v.v3 as u64),
  )
}

pub fn u32x4_dot(a: U32x4, b: U32x4) -> u64 {
  let p0: u64 = wrapping_mul(a.v0 as u64, b.v0 as u64)
  let p1: u64 = wrapping_mul(a.v1 as u64, b.v1 as u64)
  let p2: u64 = wrapping_mul(a.v2 as u64, b.v2 as u64)
  let p3: u64 = wrapping_mul(a.v3 as u64, b.v3 as u64)
  wrapping_add(wrapping_add(p0, p1), wrapping_add(p2, p3))
}

// ============================================================================
// 5. I16x8: 8-Lane 128-Bit Signed i16 Vector
// ============================================================================

pub struct I16x8 {
  pub v0: i16,
  pub v1: i16,
  pub v2: i16,
  pub v3: i16,
  pub v4: i16,
  pub v5: i16,
  pub v6: i16,
  pub v7: i16,
}

pub fn i16x8_new(
  v0: i16, v1: i16, v2: i16, v3: i16,
  v4: i16, v5: i16, v6: i16, v7: i16,
) -> I16x8 {
  I16x8(v0, v1, v2, v3, v4, v5, v6, v7)
}

pub fn i16x8_splat(x: i16) -> I16x8 {
  I16x8(x, x, x, x, x, x, x, x)
}

pub fn i16x8_zero() -> I16x8 {
  I16x8(0i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16, 0i16)
}

pub fn i16x8_load(src: &[i16], off: usize) -> I16x8
  requires src.len() >= off + 8usize
{
  let mut v0: i16 = 0i16; let mut v1: i16 = 0i16; let mut v2: i16 = 0i16; let mut v3: i16 = 0i16
  let mut v4: i16 = 0i16; let mut v5: i16 = 0i16; let mut v6: i16 = 0i16; let mut v7: i16 = 0i16
  for k in 0usize..8usize {
    let x: i16 = src[off + k]
    if k == 0usize { v0 = x }
    else if k == 1usize { v1 = x }
    else if k == 2usize { v2 = x }
    else if k == 3usize { v3 = x }
    else if k == 4usize { v4 = x }
    else if k == 5usize { v5 = x }
    else if k == 6usize { v6 = x }
    else { v7 = x }
  }
  I16x8(v0, v1, v2, v3, v4, v5, v6, v7)
}

pub fn i16x8_store(v: I16x8, dst: &mut [i16], off: usize)
  requires dst.len() >= off + 8usize
{
  for k in 0usize..8usize {
    let x: i16 = if k == 0usize { v.v0 }
      else if k == 1usize { v.v1 }
      else if k == 2usize { v.v2 }
      else if k == 3usize { v.v3 }
      else if k == 4usize { v.v4 }
      else if k == 5usize { v.v5 }
      else if k == 6usize { v.v6 }
      else { v.v7 }
    dst[off + k] = x
  }
}

pub fn i16x8_load_checked(src: &[i16], off: usize, out: &mut I16x8) -> bool {
  if src.len() >= 8usize && off <= src.len() - 8usize && src.len() >= off + 8usize {
    *out = i16x8_load(src, off)
    return true
  }
  false
}

pub fn i16x8_store_checked(v: I16x8, dst: &mut [i16], off: usize) -> bool {
  if dst.len() >= 8usize && off <= dst.len() - 8usize && dst.len() >= off + 8usize {
    i16x8_store(v, dst, off)
    return true
  }
  false
}

pub fn i16x8_add(a: I16x8, b: I16x8) -> I16x8 {
  I16x8(
    wrapping_add(a.v0, b.v0), wrapping_add(a.v1, b.v1),
    wrapping_add(a.v2, b.v2), wrapping_add(a.v3, b.v3),
    wrapping_add(a.v4, b.v4), wrapping_add(a.v5, b.v5),
    wrapping_add(a.v6, b.v6), wrapping_add(a.v7, b.v7),
  )
}

pub fn i16x8_sub(a: I16x8, b: I16x8) -> I16x8 {
  I16x8(
    wrapping_sub(a.v0, b.v0), wrapping_sub(a.v1, b.v1),
    wrapping_sub(a.v2, b.v2), wrapping_sub(a.v3, b.v3),
    wrapping_sub(a.v4, b.v4), wrapping_sub(a.v5, b.v5),
    wrapping_sub(a.v6, b.v6), wrapping_sub(a.v7, b.v7),
  )
}

pub fn i16x8_mul(a: I16x8, b: I16x8) -> I16x8 {
  I16x8(
    wrapping_mul(a.v0, b.v0), wrapping_mul(a.v1, b.v1),
    wrapping_mul(a.v2, b.v2), wrapping_mul(a.v3, b.v3),
    wrapping_mul(a.v4, b.v4), wrapping_mul(a.v5, b.v5),
    wrapping_mul(a.v6, b.v6), wrapping_mul(a.v7, b.v7),
  )
}

pub fn i16x8_fma(a: I16x8, b: I16x8, c: I16x8) -> I16x8 {
  I16x8(
    wrapping_add(wrapping_mul(a.v0, b.v0), c.v0),
    wrapping_add(wrapping_mul(a.v1, b.v1), c.v1),
    wrapping_add(wrapping_mul(a.v2, b.v2), c.v2),
    wrapping_add(wrapping_mul(a.v3, b.v3), c.v3),
    wrapping_add(wrapping_mul(a.v4, b.v4), c.v4),
    wrapping_add(wrapping_mul(a.v5, b.v5), c.v5),
    wrapping_add(wrapping_mul(a.v6, b.v6), c.v6),
    wrapping_add(wrapping_mul(a.v7, b.v7), c.v7),
  )
}

pub fn i16x8_min(a: I16x8, b: I16x8) -> I16x8 {
  I16x8(
    min(a.v0, b.v0), min(a.v1, b.v1), min(a.v2, b.v2), min(a.v3, b.v3),
    min(a.v4, b.v4), min(a.v5, b.v5), min(a.v6, b.v6), min(a.v7, b.v7),
  )
}

pub fn i16x8_max(a: I16x8, b: I16x8) -> I16x8 {
  I16x8(
    max(a.v0, b.v0), max(a.v1, b.v1), max(a.v2, b.v2), max(a.v3, b.v3),
    max(a.v4, b.v4), max(a.v5, b.v5), max(a.v6, b.v6), max(a.v7, b.v7),
  )
}

pub fn i16x8_clamp(x: I16x8, lo: I16x8, hi: I16x8) -> I16x8 {
  i16x8_min(i16x8_max(x, lo), hi)
}

pub fn i16x8_hsum(v: I16x8) -> i32 {
  let s01: i32 = wrapping_add(v.v0 as i32, v.v1 as i32)
  let s23: i32 = wrapping_add(v.v2 as i32, v.v3 as i32)
  let s45: i32 = wrapping_add(v.v4 as i32, v.v5 as i32)
  let s67: i32 = wrapping_add(v.v6 as i32, v.v7 as i32)
  wrapping_add(wrapping_add(s01, s23), wrapping_add(s45, s67))
}

pub fn i16x8_dot(a: I16x8, b: I16x8) -> i64 {
  let p0: i64 = wrapping_mul(a.v0 as i64, b.v0 as i64)
  let p1: i64 = wrapping_mul(a.v1 as i64, b.v1 as i64)
  let p2: i64 = wrapping_mul(a.v2 as i64, b.v2 as i64)
  let p3: i64 = wrapping_mul(a.v3 as i64, b.v3 as i64)
  let p4: i64 = wrapping_mul(a.v4 as i64, b.v4 as i64)
  let p5: i64 = wrapping_mul(a.v5 as i64, b.v5 as i64)
  let p6: i64 = wrapping_mul(a.v6 as i64, b.v6 as i64)
  let p7: i64 = wrapping_mul(a.v7 as i64, b.v7 as i64)
  let s0123: i64 = wrapping_add(wrapping_add(p0, p1), wrapping_add(p2, p3))
  let s4567: i64 = wrapping_add(wrapping_add(p4, p5), wrapping_add(p6, p7))
  wrapping_add(s0123, s4567)
}

// ============================================================================
// 6. U8x16: 16-Lane 128-Bit Unsigned u8 Vector
// ============================================================================

pub struct U8x16 {
  pub v0: u8,  pub v1: u8,  pub v2: u8,  pub v3: u8,
  pub v4: u8,  pub v5: u8,  pub v6: u8,  pub v7: u8,
  pub v8: u8,  pub v9: u8,  pub v10: u8, pub v11: u8,
  pub v12: u8, pub v13: u8, pub v14: u8, pub v15: u8,
}

pub fn u8x16_new(
  v0: u8,  v1: u8,  v2: u8,  v3: u8,
  v4: u8,  v5: u8,  v6: u8,  v7: u8,
  v8: u8,  v9: u8,  v10: u8, v11: u8,
  v12: u8, v13: u8, v14: u8, v15: u8,
) -> U8x16 {
  U8x16(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15)
}

pub fn u8x16_splat(x: u8) -> U8x16 {
  U8x16(x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x)
}

pub fn u8x16_zero() -> U8x16 {
  U8x16(
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
  )
}

pub fn u8x16_load(src: &[u8], off: usize) -> U8x16
  requires src.len() >= off + 16usize
{
  let mut v0: u8 = 0u8;  let mut v1: u8 = 0u8;  let mut v2: u8 = 0u8;  let mut v3: u8 = 0u8
  let mut v4: u8 = 0u8;  let mut v5: u8 = 0u8;  let mut v6: u8 = 0u8;  let mut v7: u8 = 0u8
  let mut v8: u8 = 0u8;  let mut v9: u8 = 0u8;  let mut v10: u8 = 0u8; let mut v11: u8 = 0u8
  let mut v12: u8 = 0u8; let mut v13: u8 = 0u8; let mut v14: u8 = 0u8; let mut v15: u8 = 0u8
  for k in 0usize..16usize {
    let x: u8 = src[off + k]
    if k == 0usize { v0 = x }
    else if k == 1usize { v1 = x }
    else if k == 2usize { v2 = x }
    else if k == 3usize { v3 = x }
    else if k == 4usize { v4 = x }
    else if k == 5usize { v5 = x }
    else if k == 6usize { v6 = x }
    else if k == 7usize { v7 = x }
    else if k == 8usize { v8 = x }
    else if k == 9usize { v9 = x }
    else if k == 10usize { v10 = x }
    else if k == 11usize { v11 = x }
    else if k == 12usize { v12 = x }
    else if k == 13usize { v13 = x }
    else if k == 14usize { v14 = x }
    else { v15 = x }
  }
  U8x16(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15)
}

pub fn u8x16_store(v: U8x16, dst: &mut [u8], off: usize)
  requires dst.len() >= off + 16usize
{
  for k in 0usize..16usize {
    let x: u8 = if k == 0usize { v.v0 }
      else if k == 1usize { v.v1 }
      else if k == 2usize { v.v2 }
      else if k == 3usize { v.v3 }
      else if k == 4usize { v.v4 }
      else if k == 5usize { v.v5 }
      else if k == 6usize { v.v6 }
      else if k == 7usize { v.v7 }
      else if k == 8usize { v.v8 }
      else if k == 9usize { v.v9 }
      else if k == 10usize { v.v10 }
      else if k == 11usize { v.v11 }
      else if k == 12usize { v.v12 }
      else if k == 13usize { v.v13 }
      else if k == 14usize { v.v14 }
      else { v.v15 }
    dst[off + k] = x
  }
}

pub fn u8x16_load_checked(src: &[u8], off: usize, out: &mut U8x16) -> bool {
  if src.len() >= 16usize && off <= src.len() - 16usize && src.len() >= off + 16usize {
    *out = u8x16_load(src, off)
    return true
  }
  false
}

pub fn u8x16_store_checked(v: U8x16, dst: &mut [u8], off: usize) -> bool {
  if dst.len() >= 16usize && off <= dst.len() - 16usize && dst.len() >= off + 16usize {
    u8x16_store(v, dst, off)
    return true
  }
  false
}

pub fn u8x16_add(a: U8x16, b: U8x16) -> U8x16 {
  U8x16(
    wrapping_add(a.v0, b.v0),   wrapping_add(a.v1, b.v1),
    wrapping_add(a.v2, b.v2),   wrapping_add(a.v3, b.v3),
    wrapping_add(a.v4, b.v4),   wrapping_add(a.v5, b.v5),
    wrapping_add(a.v6, b.v6),   wrapping_add(a.v7, b.v7),
    wrapping_add(a.v8, b.v8),   wrapping_add(a.v9, b.v9),
    wrapping_add(a.v10, b.v10), wrapping_add(a.v11, b.v11),
    wrapping_add(a.v12, b.v12), wrapping_add(a.v13, b.v13),
    wrapping_add(a.v14, b.v14), wrapping_add(a.v15, b.v15),
  )
}

pub fn u8x16_sub(a: U8x16, b: U8x16) -> U8x16 {
  U8x16(
    wrapping_sub(a.v0, b.v0),   wrapping_sub(a.v1, b.v1),
    wrapping_sub(a.v2, b.v2),   wrapping_sub(a.v3, b.v3),
    wrapping_sub(a.v4, b.v4),   wrapping_sub(a.v5, b.v5),
    wrapping_sub(a.v6, b.v6),   wrapping_sub(a.v7, b.v7),
    wrapping_sub(a.v8, b.v8),   wrapping_sub(a.v9, b.v9),
    wrapping_sub(a.v10, b.v10), wrapping_sub(a.v11, b.v11),
    wrapping_sub(a.v12, b.v12), wrapping_sub(a.v13, b.v13),
    wrapping_sub(a.v14, b.v14), wrapping_sub(a.v15, b.v15),
  )
}

pub fn u8x16_mul(a: U8x16, b: U8x16) -> U8x16 {
  U8x16(
    wrapping_mul(a.v0, b.v0),   wrapping_mul(a.v1, b.v1),
    wrapping_mul(a.v2, b.v2),   wrapping_mul(a.v3, b.v3),
    wrapping_mul(a.v4, b.v4),   wrapping_mul(a.v5, b.v5),
    wrapping_mul(a.v6, b.v6),   wrapping_mul(a.v7, b.v7),
    wrapping_mul(a.v8, b.v8),   wrapping_mul(a.v9, b.v9),
    wrapping_mul(a.v10, b.v10), wrapping_mul(a.v11, b.v11),
    wrapping_mul(a.v12, b.v12), wrapping_mul(a.v13, b.v13),
    wrapping_mul(a.v14, b.v14), wrapping_mul(a.v15, b.v15),
  )
}

pub fn u8x16_fma(a: U8x16, b: U8x16, c: U8x16) -> U8x16 {
  U8x16(
    wrapping_add(wrapping_mul(a.v0, b.v0), c.v0),
    wrapping_add(wrapping_mul(a.v1, b.v1), c.v1),
    wrapping_add(wrapping_mul(a.v2, b.v2), c.v2),
    wrapping_add(wrapping_mul(a.v3, b.v3), c.v3),
    wrapping_add(wrapping_mul(a.v4, b.v4), c.v4),
    wrapping_add(wrapping_mul(a.v5, b.v5), c.v5),
    wrapping_add(wrapping_mul(a.v6, b.v6), c.v6),
    wrapping_add(wrapping_mul(a.v7, b.v7), c.v7),
    wrapping_add(wrapping_mul(a.v8, b.v8), c.v8),
    wrapping_add(wrapping_mul(a.v9, b.v9), c.v9),
    wrapping_add(wrapping_mul(a.v10, b.v10), c.v10),
    wrapping_add(wrapping_mul(a.v11, b.v11), c.v11),
    wrapping_add(wrapping_mul(a.v12, b.v12), c.v12),
    wrapping_add(wrapping_mul(a.v13, b.v13), c.v13),
    wrapping_add(wrapping_mul(a.v14, b.v14), c.v14),
    wrapping_add(wrapping_mul(a.v15, b.v15), c.v15),
  )
}

pub fn u8x16_min(a: U8x16, b: U8x16) -> U8x16 {
  U8x16(
    min(a.v0, b.v0),   min(a.v1, b.v1),   min(a.v2, b.v2),   min(a.v3, b.v3),
    min(a.v4, b.v4),   min(a.v5, b.v5),   min(a.v6, b.v6),   min(a.v7, b.v7),
    min(a.v8, b.v8),   min(a.v9, b.v9),   min(a.v10, b.v10), min(a.v11, b.v11),
    min(a.v12, b.v12), min(a.v13, b.v13), min(a.v14, b.v14), min(a.v15, b.v15),
  )
}

pub fn u8x16_max(a: U8x16, b: U8x16) -> U8x16 {
  U8x16(
    max(a.v0, b.v0),   max(a.v1, b.v1),   max(a.v2, b.v2),   max(a.v3, b.v3),
    max(a.v4, b.v4),   max(a.v5, b.v5),   max(a.v6, b.v6),   max(a.v7, b.v7),
    max(a.v8, b.v8),   max(a.v9, b.v9),   max(a.v10, b.v10), max(a.v11, b.v11),
    max(a.v12, b.v12), max(a.v13, b.v13), max(a.v14, b.v14), max(a.v15, b.v15),
  )
}

pub fn u8x16_clamp(x: U8x16, lo: U8x16, hi: U8x16) -> U8x16 {
  u8x16_min(u8x16_max(x, lo), hi)
}

pub fn u8x16_abs_diff(a: U8x16, b: U8x16) -> U8x16 {
  u8x16_sub(u8x16_max(a, b), u8x16_min(a, b))
}

pub fn u8x16_hsum(v: U8x16) -> u32 {
  let s0: u32 = wrapping_add(wrapping_add(v.v0 as u32, v.v1 as u32), wrapping_add(v.v2 as u32, v.v3 as u32))
  let s1: u32 = wrapping_add(wrapping_add(v.v4 as u32, v.v5 as u32), wrapping_add(v.v6 as u32, v.v7 as u32))
  let s2: u32 = wrapping_add(wrapping_add(v.v8 as u32, v.v9 as u32), wrapping_add(v.v10 as u32, v.v11 as u32))
  let s3: u32 = wrapping_add(wrapping_add(v.v12 as u32, v.v13 as u32), wrapping_add(v.v14 as u32, v.v15 as u32))
  wrapping_add(wrapping_add(s0, s1), wrapping_add(s2, s3))
}

pub fn u8x16_sad(a: U8x16, b: U8x16) -> u32 {
  u8x16_hsum(u8x16_abs_diff(a, b))
}

pub fn u8x16_dot(a: U8x16, b: U8x16) -> u32 {
  let p0: u32 = wrapping_add(
    wrapping_add(wrapping_mul(a.v0 as u32, b.v0 as u32), wrapping_mul(a.v1 as u32, b.v1 as u32)),
    wrapping_add(wrapping_mul(a.v2 as u32, b.v2 as u32), wrapping_mul(a.v3 as u32, b.v3 as u32)),
  )
  let p1: u32 = wrapping_add(
    wrapping_add(wrapping_mul(a.v4 as u32, b.v4 as u32), wrapping_mul(a.v5 as u32, b.v5 as u32)),
    wrapping_add(wrapping_mul(a.v6 as u32, b.v6 as u32), wrapping_mul(a.v7 as u32, b.v7 as u32)),
  )
  let p2: u32 = wrapping_add(
    wrapping_add(wrapping_mul(a.v8 as u32, b.v8 as u32), wrapping_mul(a.v9 as u32, b.v9 as u32)),
    wrapping_add(wrapping_mul(a.v10 as u32, b.v10 as u32), wrapping_mul(a.v11 as u32, b.v11 as u32)),
  )
  let p3: u32 = wrapping_add(
    wrapping_add(wrapping_mul(a.v12 as u32, b.v12 as u32), wrapping_mul(a.v13 as u32, b.v13 as u32)),
    wrapping_add(wrapping_mul(a.v14 as u32, b.v14 as u32), wrapping_mul(a.v15 as u32, b.v15 as u32)),
  )
  wrapping_add(wrapping_add(p0, p1), wrapping_add(p2, p3))
}

// ============================================================================
// 7. Verified Slice Batch Kernels (0 Checked BCE in Hot Loops, ARM64 NEON)
// ============================================================================

// Sum of Absolute Differences on u8 slices: sum_{i=0..n} |a[i] - b[i]|
pub fn sad_u8(a: &[u8], b: &[u8], n: usize) -> u64
  requires n <= a.len
  requires n <= b.len
{
  let mut acc: u64 = 0u64
  for i in 0usize..n {
    let x: u8 = a[i]
    let y: u8 = b[i]
    let d: u8 = wrapping_sub(max(x, y), min(x, y))
    acc = wrapping_add(acc, d as u64)
  }
  acc
}

// Widening signed 16-bit dot product: sum_{i=0..n} (a[i] as i64) * (b[i] as i64)
// #simd(8) directs LLVM to emit ARM64 NEON smull.4s/smull2.4s + saddw.2d/saddw2.2d.
#simd(8)
pub fn dot_i16(a: &[i16], b: &[i16], n: usize) -> i64
  requires n <= a.len
  requires n <= b.len
{
  let mut acc: i64 = 0i64
  for i in 0usize..n {
    let p: i32 = wrapping_mul(a[i] as i32, b[i] as i32)
    acc = wrapping_add(acc, p as i64)
  }
  acc
}

// Single-precision AXPY: y[i] = alpha * x[i] + y[i]
// #fast_math enables FMA contraction -> ARM64 NEON fmla.4s.
#fast_math
pub fn axpy_f32(alpha: f32, x: &[f32], y: &mut [f32], n: usize)
  requires n <= x.len
  requires n <= y.len
{
  for i in 0usize..n {
    y[i] = alpha * x[i] + y[i]
  }
}

// Wrapping 16-bit integer SAXPY: y[i] = wrapping_add(wrapping_mul(alpha, x[i]), y[i])
// Lowers to ARM64 NEON mla.8h / mla.4h.
pub fn saxpy_i16(alpha: i16, x: &[i16], y: &mut [i16], n: usize)
  requires n <= x.len
  requires n <= y.len
{
  for i in 0usize..n {
    y[i] = wrapping_add(wrapping_mul(alpha, x[i]), y[i])
  }
}

// Single-precision dot product: sum_{i=0..n} a[i] * b[i]
// #fast_math enables 4-wide NEON fmla.4s vector reduction + faddp.
#fast_math
pub fn dot_f32(a: &[f32], b: &[f32], n: usize) -> f32
  requires n <= a.len
  requires n <= b.len
{
  let mut acc: f32 = 0.0f32
  for i in 0usize..n {
    acc = acc + a[i] * b[i]
  }
  acc
}

// Double-precision AXPY: y[i] = alpha * x[i] + y[i]
// #fast_math enables FMA contraction -> ARM64 NEON fmla.2d.
#fast_math
pub fn axpy_f64(alpha: f64, x: &[f64], y: &mut [f64], n: usize)
  requires n <= x.len
  requires n <= y.len
{
  for i in 0usize..n {
    y[i] = alpha * x[i] + y[i]
  }
}

// Double-precision dot product: sum_{i=0..n} a[i] * b[i]
// #fast_math enables 2-wide NEON fmla.2d vector reduction + faddp.
#fast_math
pub fn dot_f64(a: &[f64], b: &[f64], n: usize) -> f64
  requires n <= a.len
  requires n <= b.len
{
  let mut acc: f64 = 0.0
  for i in 0usize..n {
    acc = acc + a[i] * b[i]
  }
  acc
}

// Elementwise wrapping i32 addition: dst[i] = wrapping_add(a[i], b[i]) -> ARM64 NEON add.4s
pub fn add_i32(a: &[i32], b: &[i32], dst: &mut [i32], n: usize)
  requires n <= a.len
  requires n <= b.len
  requires n <= dst.len
{
  for i in 0usize..n {
    dst[i] = wrapping_add(a[i], b[i])
  }
}

// Elementwise f32 clamp: dst[i] = min(max(src[i], lo), hi) -> ARM64 NEON fmax/fmin.4s
pub fn clamp_f32(src: &[f32], lo: f32, hi: f32, dst: &mut [f32], n: usize)
  requires n <= src.len
  requires n <= dst.len
{
  for i in 0usize..n {
    dst[i] = min(max(src[i], lo), hi)
  }
}

// ChaCha-style ARX quarter-round across N independent lanes (closing phase_ultra_metal K3
// 0-NEON SLP gap: lowers to ARM64 NEON add.4s, eor.16b, rev32.8h, shl.4s, usra.4s).
pub fn arx_quarter_round_u32(
  a: &mut [u32], b: &mut [u32], c: &mut [u32], d: &mut [u32], n: usize
)
  requires n <= a.len
  requires n <= b.len
  requires n <= c.len
  requires n <= d.len
{
  for i in 0usize..n {
    let mut va: u32 = a[i]
    let mut vb: u32 = b[i]
    let mut vc: u32 = c[i]
    let mut vd: u32 = d[i]
    va = wrapping_add(va, vb)
    vd = rotl32(vd ^ va, 16u32)
    vc = wrapping_add(vc, vd)
    vb = rotl32(vb ^ vc, 12u32)
    va = wrapping_add(va, vb)
    vd = rotl32(vd ^ va, 8u32)
    vc = wrapping_add(vc, vd)
    vb = rotl32(vb ^ vc, 7u32)
    a[i] = va
    b[i] = vb
    c[i] = vc
    d[i] = vd
  }
}

// Multi-round ChaCha-style ARX lane mixer across N independent lanes.
// Outer round loop + inner contiguous lane loop keeps every round 4-wide NEON vectorized.
pub fn arx_mix_rounds_u32(
  a: &mut [u32], b: &mut [u32], c: &mut [u32], d: &mut [u32], n: usize, rounds: usize
)
  requires n <= a.len
  requires n <= b.len
  requires n <= c.len
  requires n <= d.len
{
  for _r in 0usize..rounds {
    for i in 0usize..n {
      let mut va: u32 = a[i]
      let mut vb: u32 = b[i]
      let mut vc: u32 = c[i]
      let mut vd: u32 = d[i]
      va = wrapping_add(va, vb)
      vd = rotl32(vd ^ va, 16u32)
      vc = wrapping_add(vc, vd)
      vb = rotl32(vb ^ vc, 12u32)
      va = wrapping_add(va, vb)
      vd = rotl32(vd ^ va, 8u32)
      vc = wrapping_add(vc, vd)
      vb = rotl32(vb ^ vc, 7u32)
      a[i] = va
      b[i] = vb
      c[i] = vc
      d[i] = vd
    }
  }
}

// ============================================================================
// 8. Fail-Closed Checked Wrappers for Batch Kernels (No Traps on Bad Lengths)
// ============================================================================

pub fn sad_u8_checked(a: &[u8], b: &[u8], n: usize, out: &mut u64) -> bool {
  if n <= a.len && n <= b.len {
    *out = sad_u8(a, b, n)
    return true
  }
  false
}

pub fn dot_i16_checked(a: &[i16], b: &[i16], n: usize, out: &mut i64) -> bool {
  if n <= a.len && n <= b.len {
    *out = dot_i16(a, b, n)
    return true
  }
  false
}

pub fn axpy_f32_checked(alpha: f32, x: &[f32], y: &mut [f32], n: usize) -> bool {
  if n <= x.len && n <= y.len {
    axpy_f32(alpha, x, y, n)
    return true
  }
  false
}

pub fn saxpy_i16_checked(alpha: i16, x: &[i16], y: &mut [i16], n: usize) -> bool {
  if n <= x.len && n <= y.len {
    saxpy_i16(alpha, x, y, n)
    return true
  }
  false
}

pub fn dot_f32_checked(a: &[f32], b: &[f32], n: usize, out: &mut f32) -> bool {
  if n <= a.len && n <= b.len {
    *out = dot_f32(a, b, n)
    return true
  }
  false
}

pub fn axpy_f64_checked(alpha: f64, x: &[f64], y: &mut [f64], n: usize) -> bool {
  if n <= x.len && n <= y.len {
    axpy_f64(alpha, x, y, n)
    return true
  }
  false
}

pub fn dot_f64_checked(a: &[f64], b: &[f64], n: usize, out: &mut f64) -> bool {
  if n <= a.len && n <= b.len {
    *out = dot_f64(a, b, n)
    return true
  }
  false
}

pub fn add_i32_checked(a: &[i32], b: &[i32], dst: &mut [i32], n: usize) -> bool {
  if n <= a.len && n <= b.len && n <= dst.len {
    add_i32(a, b, dst, n)
    return true
  }
  false
}

pub fn clamp_f32_checked(src: &[f32], lo: f32, hi: f32, dst: &mut [f32], n: usize) -> bool {
  if lo <= hi && n <= src.len && n <= dst.len {
    clamp_f32(src, lo, hi, dst, n)
    return true
  }
  false
}

pub fn arx_quarter_round_u32_checked(
  a: &mut [u32], b: &mut [u32], c: &mut [u32], d: &mut [u32], n: usize
) -> bool {
  if n <= a.len && n <= b.len && n <= c.len && n <= d.len {
    arx_quarter_round_u32(a, b, c, d, n)
    return true
  }
  false
}

pub fn arx_mix_rounds_u32_checked(
  a: &mut [u32], b: &mut [u32], c: &mut [u32], d: &mut [u32], n: usize, rounds: usize
) -> bool {
  if n <= a.len && n <= b.len && n <= c.len && n <= d.len {
    arx_mix_rounds_u32(a, b, c, d, n, rounds)
    return true
  }
  false
}
