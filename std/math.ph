// std/math.ph: Pure safe Phase scalar math utilities.

pub fn min_i64(a: i64, b: i64) -> i64 {
  if a < b { a } else { b }
}

pub fn max_i64(a: i64, b: i64) -> i64 {
  if a > b { a } else { b }
}

pub fn abs_i64(x: i64) -> i64 {
  if x < 0 { -x } else { x }
}

pub fn clamp_i64(x: i64, lo: i64, hi: i64) -> i64 {
  if x < lo {
    return lo
  }
  if x > hi {
    return hi
  }
  x
}

pub fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo {
    return lo
  }
  if x > hi {
    return hi
  }
  x
}

pub fn gcd(a_in: i64, b_in: i64) -> i64 {
  let mut a = abs_i64(a_in)
  let mut b = abs_i64(b_in)
  while b != 0 {
    let t = a % b
    a = b
    b = t
  }
  a
}

pub fn lcm(a: i64, b: i64) -> i64 {
  if a == 0 || b == 0 {
    return 0
  }
  abs_i64((a / gcd(a, b)) * b)
}

pub fn pow_i64(base_in: i64, exp_in: i64) -> i64 {
  if exp_in <= 0 {
    return 1
  }
  let mut res: i64 = 1
  let mut b = base_in
  let mut e = exp_in
  while e > 0 {
    if e % 2 != 0 {
      res = res * b
    }
    e = e / 2
    if e > 0 {
      b = b * b
    }
  }
  res
}

// Round the scaled magnitude to the nearest integer, halfway away from zero.
// Normalize negative zero when the rounded amount is zero. For money already
// in decimal text, parse_fixed and format_fixed keep every integer unit exact.
pub fn round_to(x: f64, places: usize) -> f64
    requires places <= 22
{
  let mut scale = 1.0
  for i in 0..places { scale *= 10.0 }
  let product = x * scale
  // At 2^53 units the spacing of the input already exceeds one unit.
  let magnitude = if x < 0.0 { -product } else { product }
  if magnitude >= 9007199254740992.0 { return x }
  if magnitude >= 2251799813685248.0 {
    // At this scale the floating product can turn an exact cent into a tie.
    // Its integer part is exact or one too high. Recover that bit and the
    // half-unit bit from significand * 5^places. Both fit in the low word.
    // Normalize with exact powers of two. No app-defined bit casts or
    // wrapping operators can affect this calculation. The scaled product
    // is in [2^51, 2^53), so the shift is at most 53 for 0..22 places.
    let mut mantissa = if x < 0.0 { -x } else { x }
    let mut shifts = 0usize
    while mantissa < 4503599627370496.0 {
      mantissa *= 2.0
      shifts += 1
    }
    if shifts <= places { return x }
    let shift = (shifts - places) as u64
    let mut low = mantissa as u64
    for i in 0..places { low = (low & 0x1fffffffffffffffu64) * 5u64 }
    let mut whole = magnitude as u64
    if (whole & 1u64) != ((low >> shift) & 1u64) { whole -= 1u64 }
    whole += (low >> (shift - 1u64)) & 1u64
    let y = (whole as f64) / scale
    return if x < 0.0 { -y } else { y }
  }
  if x != x { return x }
  let mut units = magnitude as u64
  if magnitude - (units as f64) >= 0.5 { units += 1u64 }
  if units == 0u64 { return 0.0 }
  let y = (units as f64) / scale
  if x < 0.0 { -y } else { y }
}

// Ordered comparisons reject both infinities and NaNs.
pub fn is_finite(x: f64) -> bool {
  x >= -1.7976931348623157e308 && x <= 1.7976931348623157e308
}

// Reject signed overflow without modifying the total.
pub fn add_checked(total: &mut i64, value: i64) -> bool {
  let old = *total
  if value > 0 && old > 9223372036854775807 - value { return false }
  if value < 0 && old < (-9223372036854775807 - 1) - value { return false }
  *total = old + value
  true
}
