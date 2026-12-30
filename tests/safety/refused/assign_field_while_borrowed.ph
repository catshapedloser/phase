// refused: E_BORROW_ALIAS
struct P { x: i64, y: i64 }
fn go(a: &mut i64, p: &mut P) { }
pub fn main() -> i32 { let mut p = P(1i64, 2i64)
  let r = &mut p.x
  p.x = 9i64
  *r = 5i64
  print_i64(p.x)
  0i32 }
