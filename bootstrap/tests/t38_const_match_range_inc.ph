// Test 38: Top-level const, match expressions, and inclusive range for..= loops
const BASE: i64 = 100
const OFFSET: i64 = -7
const GAIN: f32 = 0.1f32
const SCALE: f64 = - 1.25e-1f64
const HIGH: u64 = 0x8000000000000000u64

fn sum_limits() -> usize {
  let i = 3usize
  let mut total = 0usize
  for i in 0usize..i { total += i + 1usize }
  // Computing the end must leave the starting value untouched.
  for i in 0usize..(if i > 0usize { let bound = i; bound } else { 0usize }) {
    total += i + 1usize
  }
  for j in 0usize..0x8000000000000000usize {
    total += 1usize
    break
  }
  for byte in 254u8..255u8 {
    if byte + 2u8 != 0u8 { return 0usize }
  }
  for small in 126i8..127i8 {
    if small + 2i8 != -128i8 { return 0usize }
  }
  total
}

fn sign_extend(HIGH: i64) -> i64 { HIGH >> 1u32 }

fn read_high(values: &[u64], pick: bool) -> u64 {
  let v = if pick { values[0usize] } else { 0u64 }
  (v >> 63u32) + (values[0usize] >> 63u32)
}

#test
fn test_typed_constants() {
  let edge = 16777216.0f32
  assert(edge + 1.0f32 == edge)
  assert(16777217.0f64 as f32 == edge)
  let word = 4294967295u32
  assert(word + 1u32 == 0u32)
  assert(word as i32 == -1i32)
  assert((word * 3u32) >> 31u32 == 1u32)
  assert((1 + word) >> 31u32 == 0u32)
  let s = 2147483647i32
  assert((s + 1i32) >> 31u32 == -1i32)
  let xs = [HIGH]
  let pick = match 1 { 1 => HIGH, _ => 0u64 }
  assert((pick >> 63u32) == 1u64)
  assert((xs[0usize] >> 63u32) == 1u64)
  let full = if false { 0 } else { 4294967295u32 }
  assert((full + 1u32) >> 31u32 == 0u32)
  assert(HIGH > 0u64)
  assert((HIGH / 2u64) >> 62u32 == 1u64)
  assert(HIGH % 3u64 == 2u64)
  assert((HIGH as f64) > 0.0f64)
  assert((HIGH as f64) as u64 == HIGH)
  assert(max(HIGH, 1u64) == HIGH)
  assert(min(HIGH, 1u64) == 1u64)
  let pair = [16777216.0f32, 1.0f32]
  assert(pair[0usize] + pair[1usize] == edge)
  assert(abs(edge) + abs(1.0f32) == edge)
  assert(bitcast_f32_u32(bitcast_u32_f32(0x80000000u32)) == 0x80000000u32)
  assert(bitcast_f32_u32(GAIN) == 0x3dcccccdu32)
  assert(GAIN == 0.1f32)
  assert(SCALE * 8.0f64 == -1.0f64)
  assert(sign_extend(-4) == -2)
  assert(HIGH >> 63u32 == 1u64)
  region bits {
    let mut data = alloc<u64>(1usize) in bits
    data[0usize] = HIGH
    assert(read_high(data, true) == 2u64)
    assert(read_high(data, false) == 1u64)
  }
}

pub fn classify_code(x: i64) -> i64 {
  match x {
    1 => 11,
    0 => 22,
    2 => 333,
    _ => 44
  }
}

pub fn sum_inclusive(n: i64) -> i64 {
  let mut acc: i64 = 0
  for i in 1..=n {
    acc += i
  }
  acc
}

#test
fn test_const_match_range() {
  assert(BASE + OFFSET == 93)
  assert(classify_code(1) == 11)
  assert(classify_code(0) == 22)
  assert(classify_code(2) == 333)
  assert(classify_code(99) == 44)
  assert(sum_limits() == 13usize)
  assert(sum_inclusive(10) == 55)
}

pub fn main() -> i64 {
  if sum_limits() != 13usize { return 0 }
  // 100 + (-7) + 55 + 11 + 22 + 333 + 44 = 558
  BASE + OFFSET + sum_inclusive(10) + classify_code(1) + classify_code(0) + classify_code(2) + classify_code(99)
}
