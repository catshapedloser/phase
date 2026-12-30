// refused: E_REGION_ESCAPE
use std::collections::VecI64;
struct H { v: VecI64, p: &[i64] }
impl H { fn tie(&mut self) { self.p = self.v.as_slice() } }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut w = VecI64::new()
  w.push(3i64)
  let mut h = H(w, &c[0usize..4usize])
  h.tie()
  h.v.free()
  print_i64(h.p[0])
  0i32 }
