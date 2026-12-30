// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn go(c: bool) -> i64 { let h = H(mkv(1i64))
  if c { let mut w = h.v
    w.free() }
  h.v.get(0usize) }
pub fn main() -> i32 { print_i64(go(true))
  0i32 }
