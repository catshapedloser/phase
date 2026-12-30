// refused: E_BORROW_ALIAS
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn drop_h(h: H) -> i64 { let mut w = h.v
  w.free()
  1i64 }
pub fn main() -> i32 { let mut h = H(mkv(1i64))
  let r = &h.v
  h.v = mkv(7i64)
  print_i64(r.get(0usize))
  0i32 }
