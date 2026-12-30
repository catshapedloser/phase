// stops: integer sub overflow
fn f(a: usize) -> usize { a - 1usize + 1usize }
pub fn main() -> i32 { print_i64(f(0usize) as i64)
  0i32 }
