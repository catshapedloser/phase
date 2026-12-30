// stops: signed division overflow (INT_MIN / -1)
fn f(a: i32, b: i32) -> i32 { a % b }
pub fn main() -> i32 { print_i64(f(-2147483647i32 - 1i32, -1i32) as i64)
  0i32 }
