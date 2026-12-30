// stops: integer mul overflow
fn f(a: i32) -> i32 { let x = a & 0x1fffffff
  x * 8 + 0 }
pub fn main() -> i32 { print_i64(f(-1) as i64)
  0i32 }
