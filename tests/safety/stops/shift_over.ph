// stops: shift count out of bit-width bounds
fn f(a: i32, b: i32) -> i32 { a << b }
pub fn main() -> i32 { print_i64(f(1i32, 40i32) as i64)
  0i32 }
