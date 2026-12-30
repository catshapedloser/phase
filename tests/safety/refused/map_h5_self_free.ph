// refused: E_BORROW_ALIAS
use std::collections::VecI64;
struct H { v: VecI64, p: &[i64] }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut w = VecI64::new()
  w.push(3i64)
  let mut h = H(w, &c[0usize..4usize])
  h.p = h.v.as_slice()
  h.v.free()
  print_i64(h.p[0])
  0i32 }
