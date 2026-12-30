// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
fn eat(v: VecI64) { let mut w = v
  w.free() }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  if v.len == 1usize { eat(v) }
  print_i64(v.get(0usize))
  0i32
}
