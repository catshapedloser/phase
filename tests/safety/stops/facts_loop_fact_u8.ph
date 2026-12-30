// stops: integer add overflow
fn f(v0: u8, n: usize) -> u8 { let mut v = v0
  for i in 0usize..n { v = 2u8 }
  v + 1u8 }
pub fn main() -> i32 { print_i64(f(255u8, 0usize) as i64)
  0i32 }
