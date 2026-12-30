// stops: integer add overflow
fn f(a: i64) -> i64 { let y = a + 1i64
  y - y }
pub fn main() -> i32 { print_i64(f(9223372036854775807i64))
  0i32 }
