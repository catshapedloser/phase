// prints: 7
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
pub fn main() -> i32 { let mut h = H(mkv(1i64))
  let mut w = h.v
  h.v = mkv(7i64)
  w.free()
  print_i64(h.v.get(0usize))
  h.v.free()
  0i32 }
