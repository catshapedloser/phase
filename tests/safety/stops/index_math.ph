// stops: integer sub overflow
fn f(s: &[i64], i: usize) -> i64 { s[i - 1usize + 1usize] }
pub fn main() -> i32 { print_i64(f(&[7i64, 8i64], 0usize))
  0i32 }
