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
fn f(o: &O) -> Option<H> { Some(o.i) }
pub fn main() -> i32 { let o = O(H(mkv(1i64)), 0i64)
  drop_h(f(&o).unwrap())
  print_i64(o.i.v.get(0usize))
  0i32 }
