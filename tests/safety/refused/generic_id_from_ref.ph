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
fn id<T>(t: T) -> T { t }
fn f(h: &H) -> VecI64 { id(h.v) }
pub fn main() -> i32 { let h = H(mkv(1i64))
  let mut w = f(&h)
  w.free()
  print_i64(h.v.get(0usize))
  0i32 }
