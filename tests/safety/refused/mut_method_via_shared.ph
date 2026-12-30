// refused: E_IMMUT_BORROW
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn drop_h(h: H) -> i64 { let mut w = h.v
  w.free()
  1i64 }
impl H { fn eat(self) -> i64 { let mut w = self.v
    w.free()
    1i64 }
  fn with(self, o: &H) -> i64 { let mut w = self.v
    w.free()
    o.v.get(0usize) }
  fn take(self, o: H) -> i64 { let mut w = self.v
    w.free()
    o.v.get(0usize) }
  fn set(&mut self, x: i64) { self.v.push(x) } }
fn go(h: &H) { let mut r = h
  r.set(5i64) }
pub fn main() -> i32 { let h = H(mkv(1i64))
  go(&h)
  print_i64(h.v.len as i64)
  0i32 }
