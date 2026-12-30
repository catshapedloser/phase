// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
fn cp(d: &mut VecI64, v: &VecI64) { *d = *v }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let mut u = VecI64::new()
  cp(&mut u, &v)
  u.free()
  print_i64(v.get(0usize))
  0i32 }
