// stops: integer add overflow
fn f(s: &[i32]) -> i32 { let mut t = 0i32
  for i in 0usize..s.len { t = t + s[i] }
  t }
pub fn main() -> i32 { print_i64(f(&[2147483647i32, 1i32, -5i32, 0i32, 0i32, 0i32, 0i32, 0i32]) as i64)
  0i32 }
