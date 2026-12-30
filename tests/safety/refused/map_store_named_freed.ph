// refused: E_BORROW_ALIAS
use std::collections::VecI64;
struct H { p: &[i64] }
fn put<@r>(h: &mut H@r, x: &[i64]@r) { h.p = x }
pub fn main() -> i32 { let c = [1i64, 5i64, 1i64, 1i64]
  let mut v = VecI64::new()
  v.push(3i64)
  let mut h = H(&c[0usize..4usize])
  put(&mut h, v.as_slice())
  v.free()
  print_i64(h.p[0])
  0i32 }
