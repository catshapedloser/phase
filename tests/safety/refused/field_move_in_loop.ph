// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
pub fn main() -> i32 { let h = H(mkv(1i64))
  for i in 0..2 { let mut w = h.v
    w.free() }
  0i32 }
