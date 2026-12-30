// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct Holder { v: VecI64 }
pub fn main() -> i32 {
  let mut h = Holder(VecI64::new())
  h.v.push(41i64)
  let mut g = h
  g.v.free()
  h.v.push(7i64)
  print_i64(h.v.get(0usize))
  0i32
}
