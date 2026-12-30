// prints: 4 4 247 24464 -128 4 230 4 34 1
// fixed: Phase's own Mac writer worked out 250 + 10 ahead of time as 260 in a number that holds 255 at most

fn a8(a: u8, b: u8) -> u8 { wrapping_add(a, b) }
fn s8(a: u8, b: u8) -> u8 { wrapping_sub(a, b) }
fn m16(a: u16, b: u16) -> u16 { wrapping_mul(a, b) }
fn i8a(a: i8, b: i8) -> i8 { wrapping_add(a, b) }
fn a32(a: u32, b: u32) -> u32 { wrapping_add(a, b) }
pub fn main() -> i32 {
  let a: u8 = 250u8
  print_i64(wrapping_add(a, 10u8) as i64)
  print_i64(a8(250u8, 10u8) as i64)
  print_i64(s8(1u8, 10u8) as i64)
  print_i64(m16(300u16, 300u16) as i64)
  print_i64(i8a(127i8, 1i8) as i64)
  print_i64(a32(4294967295u32, 5u32) as i64)
  let mut n = 200u8
  for i in 0..3 { n = wrapping_add(n, 30u8); print_i64(n as i64) }
  if wrapping_add(a, 10u8) == 4u8 { print_i64(1) } else { print_i64(0) }
  0i32
}
