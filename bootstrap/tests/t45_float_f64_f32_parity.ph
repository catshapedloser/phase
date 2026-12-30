// Test 45: IEEE-754 f32/f64 float literals, arithmetic, comparisons, casts, alloc<f32>/alloc<f64>, and dot product

pub fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 {
    return -x
  }
  x
}

pub fn dot_f64(a: &[f64], b: &[f64]) -> f64
  requires a.len == b.len
{
  let mut acc: f64 = 0.0f64
  for i in 0usize..a.len {
    acc = acc + a[i] * b[i]
  }
  acc
}

// Two read windows and a write window, with a reused outer name in
// the loop bound. The tail and the bytes on either side must survive.
#fast_math
fn update_row(x: &mut [f32], y: &[f32], a: usize, b: usize, n: usize, gain: f32) -> f32 {
  let mut total = 1.0f32
  let i = n
  for i in 0usize..i {
    let u = x[a + i]
    let v = y[b + i]
    total = total + u * v
  }
  for i in 0usize..n {
    let u = x[a + i]
    let v = y[b + i]
    x[a + i] = u + gain * v
  }
  total
}

fn check_row() -> bool {
  region r {
    let mut x = alloc<f32>(70usize) in r
    let mut y = alloc<f32>(72usize) in r
    for i in 0usize..70usize { x[i] = i as f32 }
    for i in 0usize..72usize { y[i] = 2.0f32 }
    let zero = update_row(x, y, 70usize, 72usize, 0usize, 0.5f32)
    let score = update_row(x, y, 2usize, 3usize, 65usize, 0.5f32)
    if zero != 1.0f32 || score != 4421.0f32 { return false }
    for i in 0usize..70usize {
      let add = if i >= 2usize && i < 67usize { 1.0f32 } else { 0.0f32 }
      if x[i] != (i as f32) + add { return false }
    }
    true
  }
}

#test
fn test_float_arith_and_dot() {
  assert(check_row())
  assert(abs_f32(-3.5f32) == 3.5f32)
  assert(abs_f32(2.25f32) == 2.25f32)
  let s: f64 = (1.5e2 + 50.0) / 4.0
  // (150 + 50) / 4 = 50.0
  assert((s as i64) == 50)

  region r {
    let mut xs = alloc<f64>(4usize) in r
    let mut ys = alloc<f64>(4usize) in r
    xs[0] = 1.5; xs[1] = 2.0; xs[2] = 3.5; xs[3] = 4.0
    ys[0] = 2.0; ys[1] = 3.0; ys[2] = 2.0; ys[3] = 5.0
    // 3.0 + 6.0 + 7.0 + 20.0 = 36.0
    let d: f64 = dot_f64(xs, ys)
    assert((d as i64) == 36)
  }
}

fn check_conversions() -> bool {
  // Values on both sides of a tie. A stop at f64 would lose the last bit.
  if bitcast_f32_u32(9223372586610589695u64 as f32) != 0x5f000000u32 { return false }
  if bitcast_f32_u32(9223372586610589696u64 as f32) != 0x5f000000u32 { return false }
  if bitcast_f32_u32(9223372586610589697u64 as f32) != 0x5f000001u32 { return false }
  if bitcast_f32_u32(4611686293305294849i64 as f32) != 0x5e800001u32 { return false }
  if bitcast_f32_u32(-4611686293305294849i64 as f32) != 0xde800001u32 { return false }
  if clz64(4294967297i64 as u32 as u64) != 63u64 { return false }
  if (255i64 as i8 as i64) != -1 { return false }
  // A raw bit copy preserves even a signaling NaN. A numeric conversion quiets it.
  let raw = bitcast_u32_f32(0xff800001u32)
  if bitcast_f32_u32(raw) != 0xff800001u32 { return false }
  bitcast_f64_u64(raw as f64) == 0xfff8000020000000u64
}

pub fn main() -> i64 {
  if !check_conversions() { return 0 }
  if !check_row() { return 0 }
  let a: f64 = 12.5
  let b: f64 = 1.0e2
  // 12.5 * 100.0 = 1250.0 -> 1250
  let mut total: f64 = a * b
  if abs_f32(-0.5f32) == 0.5f32 {
    total = total + 0.0
  }
  total as i64
}
