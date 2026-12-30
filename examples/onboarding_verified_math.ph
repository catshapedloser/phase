// Onboarding Example: functions, requires contracts, #test assertions, and main.
fn clamp_nonneg(x: i64, hi: i64) -> i64
  requires hi >= 0
{
  if x < 0 {
    return 0;
  }
  if x > hi {
    return hi;
  }
  return x;
}

fn sum_to_n(n: i64) -> i64
  requires n >= 0
{
  let mut acc: i64 = 0
  let mut i: i64 = 1
  while i <= n {
    acc = acc + i
    i = i + 1;
  }
  return acc;
}

#test
fn test_clamp_nonneg() {
  assert clamp_nonneg(-5, 10) == 0
  assert clamp_nonneg(4, 10) == 4
  assert clamp_nonneg(99, 10) == 10;
}

#test
fn test_sum_to_n() {
  assert sum_to_n(0) == 0
  assert sum_to_n(10) == 55
  assert sum_to_n(100) == 5050;
}

fn main() -> i64 {
  let s: i64 = sum_to_n(10)
  print_i64(clamp_nonneg(s, 100))
  return 0;
}
