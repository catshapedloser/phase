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
struct Q { o: Option<VecI64> }
pub fn main() -> i32 { let q = Q(Some(mkv(1i64)))
  let mut a = q.o.unwrap()
  let mut b = q.o.unwrap()
  a.free()
  b.free()
  0i32 }
