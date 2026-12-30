// stops: integer mul overflow
fn f(a: i64) -> i64 { (a * 4i64) * 0i64 }
pub fn main() -> i32 { print_i64(f(9223372036854775807i64))
  0i32 }
