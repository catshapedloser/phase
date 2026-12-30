// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
fn eat(v: VecI64) { let mut w = v
  w.free() }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  for i in 0i64..2i64 { eat(v) }
  0i32
}
