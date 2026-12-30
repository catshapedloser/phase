fn sum_digits(n: i64) -> i64 {
  let mut x: i64 = n
  let mut s: i64 = 0
  while x > 0 {
    s = s + (x % 10)
    x = x / 10
  }
  return s
}

fn digital_root(n: i64) -> i64 {
  let mut x: i64 = n
  while x >= 10 {
    x = sum_digits(x)
  }
  return x
}

fn main() -> i64 {
  return digital_root(9875)
}
