// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
impl H { fn take(&self) -> VecI64 { self.v } }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let h = H(v)
  let mut w = h.take()
  w.free()
  print_i64(h.v.get(0usize))
  0i32 }
