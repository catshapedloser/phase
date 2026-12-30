// stops: integer add overflow
fn f(v0: i64, n: usize) -> i64 { let mut v = v0
  for i in 0usize..n { v = 3i64 }
  v + 1i64 }
pub fn main() -> i32 { print_i64(f(9223372036854775807i64, 0usize))
  0i32 }
