// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64, n: i64 }
fn eat(h: H) { let mut g = h
  g.v.free() }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let h = H(v, 3i64)
  eat(h)
  print_i64(h.v.get(0usize))
  0i32 }
