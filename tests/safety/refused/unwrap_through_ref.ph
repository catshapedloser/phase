// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
fn grab(o: &Option<VecI64>) -> VecI64 { o.unwrap() }
pub fn main() -> i32 { let o = Some(mkv(1i64))
  let mut a = grab(&o)
  a.free()
  let mut b = grab(&o)
  print_i64(b.get(0usize))
  0i32 }
