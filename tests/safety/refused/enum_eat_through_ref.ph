// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn drop_h(h: H) -> i64 { let mut w = h.v
  w.free()
  1i64 }
enum E { A(VecI64), B }
impl E { fn eat(self) -> i64 { match self { A(v) => { let mut w = v
      w.free()
      1i64 }
    B => 0i64 } }
  fn peek(&self) -> i64 { 1i64 } }
fn go(e: &E) -> i64 { e.eat() }
pub fn main() -> i32 { let e = E::A(mkv(1i64))
  go(&e)
  print_i64(go(&e))
  0i32 }
