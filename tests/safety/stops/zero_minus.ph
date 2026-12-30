// stops: integer sub overflow
fn f(a: i32) -> i32 { 0i32 - a }
pub fn main() -> i32 { print_i64(f(-2147483647i32 - 1i32) as i64)
  0i32 }
