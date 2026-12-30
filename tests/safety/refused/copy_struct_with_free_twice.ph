// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn eat(h: H) { let mut x = h
  x.v.free() }
pub fn main() -> i32 { let h = H(mkv(1i64))
  let t = [h]
  eat(h)
  0i32 }
