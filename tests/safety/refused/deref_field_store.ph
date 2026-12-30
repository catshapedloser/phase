// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
fn steal(v: &VecI64) -> i64 { let mut h = H(VecI64::new())
  h.v = *v
  h.v.free()
  0i64 }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  steal(&v)
  print_i64(v.get(0usize))
  0i32 }
