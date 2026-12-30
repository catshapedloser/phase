// stops: integer add overflow
fn f(n: i32) -> i32 { let mut t = 0i32
  for i in 0..n { t = t + i }
  t }
pub fn main() -> i32 { print_i64(f(100000i32) as i64)
  0i32 }
