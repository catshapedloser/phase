// stops: integer add overflow
fn f(a: i32) -> i32 { let mut x = a
  x += 1i32
  x }
pub fn main() -> i32 { print_i64(f(2147483647i32) as i64)
  0i32 }
