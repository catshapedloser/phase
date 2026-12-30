// refused: E_BORROW_ALIAS
use std::collections::VecI64;
struct H { p: &[i64] }
pub fn main() -> i32 { let mut v = VecI64::new()
  v.push(3i64)
  let c = [1i64; 4]
  let mut h = H(&c[0usize..4usize])
  let q = &mut h
  q.p = v.as_slice()
  v.free()
  print_i64(h.p[0])
  0i32 }
