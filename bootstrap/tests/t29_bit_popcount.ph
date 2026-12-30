fn popcount(x: i64) -> i64 {
  let mut n: i64 = x
  let mut count: i64 = 0
  while n > 0 {
    count = count + (n % 2)
    n = n / 2
  }
  return count
}

fn main() -> i64 {
  return popcount(255) + popcount(1023) + popcount(2026)
}
