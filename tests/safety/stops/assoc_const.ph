// stops: integer add overflow
fn f(a: i32) -> i32 { (a + 2147483647i32) + 1i32 }
pub fn main() -> i32 { print_i64(f(0i32) as i64)
  0i32 }
