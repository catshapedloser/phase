// stops: integer add overflow
fn f(a: u8, b: u8) -> u8 { let x = a & 191u8
  let y = b & 127u8
  (x ^ y) + ((x & y) << 1u8) }
pub fn main() -> i32 { print_i64(f(191u8, 127u8) as i64)
  0i32 }
