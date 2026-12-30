// stops: integer add overflow
fn f(s: &[u8]) -> u8 { let mut t = 0u8
  for i in 0usize..s.len { t = t + s[i] }
  t }
pub fn main() -> i32 { print_i64(f(&[200u8, 100u8]) as i64)
  0i32 }
