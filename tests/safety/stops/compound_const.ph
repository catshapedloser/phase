// stops: integer add overflow
fn f() -> i32 { let mut x = 2147483647i32
  x += 1i32
  x }
pub fn main() -> i32 { print_i64(f() as i64)
  0i32 }
