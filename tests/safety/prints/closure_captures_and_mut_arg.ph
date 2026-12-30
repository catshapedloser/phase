// prints: 1
fn f(g: fn(i64) -> i64, x: &mut i64) -> i64 { *x = 5i64
  g(0i64) }
pub fn main() -> i32 { let mut a = 1i64
  print_i64(f(|i| i + a, &mut a))
  0i32 }
