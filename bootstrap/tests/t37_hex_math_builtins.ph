// Test 37: Hex integer literals (0x/0X), underscore separators, and abs/min/max builtins
pub fn clamp_abs(x: i64, lo: i64, hi: i64) -> i64 {
  let ax = abs(x)
  min(max(ax, lo), hi)
}

#test
fn test_hex_and_math() {
  assert(0xFF == 255)
  assert(0X10_00 == 4096)
  assert(1_000_000 == 1000000)
  assert(abs(-42) == 42)
  assert(min(7, -3) == -3)
  assert(max(7, -3) == 7)
}

pub fn main() -> i64 {
  let a = 0x1A_2B
  let b = 1_000
  let c = clamp_abs(-250, 10, 200)
  let d = min(a, b) + max(c, 50)
  // a=6699, b=1000 -> min=1000; c=200 -> max=200; d=1200; + 0x2F(47) = 1247
  d + 0x2F
}
