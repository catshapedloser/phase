// stops: integer mul overflow
fn f(a: i32) -> i64 { if a * a >= 0i32 { 1i64 } else { 0i64 } }
pub fn main() -> i32 { print_i64(f(65536i32))
  0i32 }
