// prints: 3
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
pub fn main() -> i32 { let d = D(H(mkv(1i64)), H(mkv(2i64)))
  let mut w = d.a.v
  let mut u = d.b.v
  print_i64(w.get(0usize) + u.get(0usize))
  w.free()
  u.free()
  0i32 }
