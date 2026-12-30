// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
fn steal(s: &[VecI64]) { let mut w = s[0usize]
  w.free() }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let a = [v]
  steal(&a)
  print_i64(a[0usize].get(0usize))
  0i32 }
