// prints: -2147483648
fn f(a: i32) -> i32 { wrapping_add(a, 1i32) }
pub fn main() -> i32 { print_i64(f(2147483647i32) as i64)
  0i32 }
