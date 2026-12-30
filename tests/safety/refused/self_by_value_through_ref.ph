// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
impl H { fn eat(self) -> i64 { let mut w = self.v
    w.free()
    1i64 } }
fn go(h: &H) -> i64 { h.eat() }
pub fn main() -> i32 { let h = H(mkv(1i64))
  go(&h)
  print_i64(h.v.get(0usize))
  0i32 }
