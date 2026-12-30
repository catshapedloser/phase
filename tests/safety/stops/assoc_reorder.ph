// stops: integer sub overflow
fn f(a: i32) -> i32 { (a - 10i32) + 20i32 }
pub fn main() -> i32 { print_i64(f(-2147483645i32) as i64)
  0i32 }
