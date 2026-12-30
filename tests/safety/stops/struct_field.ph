// stops: integer add overflow
struct S { x: u8 }
fn f() -> u8 { let mut s = S(255u8)
  s.x += 1u8
  s.x }
pub fn main() -> i32 { print_i64(f() as i64)
  0i32 }
