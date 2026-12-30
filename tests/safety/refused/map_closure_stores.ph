// refused: E_REGION_ESCAPE
use std::collections::VecI64;
pub fn main() -> i32 { let c = [1i64; 4]
  let mut v = VecI64::new()
  v.push(3i64)
  let mut p = &c[0usize..4usize]
  let pp = &mut p
  let f = |x| { *pp = x }
  f(v.as_slice())
  v.free()
  print_i64(p[0])
  0i32 }
