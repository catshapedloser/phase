// stops: integer add overflow
fn f(a: u8, b: u8) -> u8 { let x = a & 128u8
  let y = b & 128u8
  (x & y) + (x | y) }
pub fn main() -> i32 { print_i64(f(255u8, 255u8) as i64)
  0i32 }
