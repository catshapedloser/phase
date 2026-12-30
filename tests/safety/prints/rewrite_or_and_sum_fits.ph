// prints: 255 510 9223372036854775804
fn or_and8(a: u8, b: u8) -> u8 { let x = a & 127u8
  let y = b & 127u8
  (x & y) + (x | y) }
fn or_and16(a: u16, b: u16) -> u16 { let x = a & 255u16
  let y = b & 255u16
  (x & y) + (x | y) }
fn times8(a: u64) -> u64 { (a & 0x1fffffffffffffffu64) * 5u64 + (a & 0x1fffffffffffffffu64) * 3u64 }
pub fn main() -> i32 { print_i64((or_and8(255u8, 255u8) as i64) + 1i64)
  print_i64(or_and16(65535u16, 65535u16) as i64)
  print_i64((times8(18446744073709551615u64) >> 1u64) as i64)
  0i32 }
