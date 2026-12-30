fn fib_iter(n: i64) -> i64 {
  if n <= 1 {
    return n
  }
  let mut a: i64 = 0
  let mut b: i64 = 1
  let mut i: i64 = 2
  while i <= n {
    let nxt: i64 = a + b
    a = b
    b = nxt
    i = i + 1
  }
  return b
}

fn main() -> i64 {
  return fib_iter(20)
}
