// stops: integer mul overflow
fn f(a: i64, b: i64) -> i64 { a * b - a * b }
pub fn main() -> i32 { print_i64(f(9223372036854775807i64, 2i64))
  0i32 }
