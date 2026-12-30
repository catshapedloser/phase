// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
fn steal(v: &VecI64) -> Option<VecI64> { Some(*v) }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  match steal(&v) { Some(w) => { let mut x = w
    x.free() }, None => {}, }
  print_i64(v.get(0usize))
  0i32 }
