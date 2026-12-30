// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
fn take(h: &mut H) -> VecI64 { h.v }
pub fn main() -> i32 {
  let mut h = H(VecI64::new())
  h.v.push(1i64)
  let mut a = take(&mut h)
  a.free()
  print_i64(h.v.get(0usize))
  0i32
}
