// stops: integer mul overflow
fn f(a: i32, b: i32, c: i32) -> i32 { a * b + a * c }
pub fn main() -> i32 { print_i64(f(65536i32, 32768i32, -32768i32) as i64)
  0i32 }
