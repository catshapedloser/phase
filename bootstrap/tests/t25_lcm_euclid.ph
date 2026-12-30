fn gcd(a: i64, b: i64) -> i64 {
  let mut x: i64 = a
  let mut y: i64 = b
  while y != 0 {
    let t: i64 = y
    y = x % y
    x = t
  }
  return x
}

fn lcm(a: i64, b: i64) -> i64 {
  return (a / gcd(a, b)) * b
}

fn main() -> i64 {
  return lcm(12, 18)
}
