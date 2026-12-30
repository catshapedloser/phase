// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
impl O { fn grab(&self) -> VecI64 { self.i.v } }
pub fn main() -> i32 { let o = O(H(mkv(1i64)), 0i64)
  let mut a = o.grab()
  a.free()
  print_i64(o.i.v.get(0usize))
  0i32 }
