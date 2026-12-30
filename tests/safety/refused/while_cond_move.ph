// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn eat(v: VecI64) -> bool { let mut x = v
  x.free()
  false }
pub fn main() -> i32 { let h = mkv(1i64)
  let mut n = 0
  while n < 3 && !eat(h) { n = n + 1 }
  0i32 }
