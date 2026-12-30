// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
fn pick(hs: &[H]) -> i64 { let mut w = hs[0usize].v
  w.free()
  hs[0usize].v.get(0usize) }
pub fn main() -> i32 {
  let mut h = H(VecI64::new())
  h.v.push(5i64)
  let arr = [h]
  print_i64(pick(&arr))
  0i32
}
