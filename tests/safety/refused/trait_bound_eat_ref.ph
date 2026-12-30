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
trait Eat { fn eat(self) -> i64 }
impl Eat for H { fn eat(self) -> i64 { let mut w = self.v
    w.free()
    1i64 } }
fn go<T: Eat>(t: &T) -> i64 { t.eat() }
pub fn main() -> i32 { let h = H(mkv(1i64))
  go(&h)
  print_i64(go(&h))
  0i32 }
