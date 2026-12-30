// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
fn steal(h: &H) -> i64 { let mut w = (*h).v
  w.free()
  0i64 }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let h = H(v)
  steal(&h)
  print_i64(h.v.get(0usize))
  0i32 }
