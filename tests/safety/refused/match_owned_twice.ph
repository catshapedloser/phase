// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
struct H { v: VecI64 }
struct O { i: H, n: i64 }
struct D { a: H, b: H }
fn mkv(x: i64) -> VecI64 { let mut v = VecI64::new()
  v.push(x)
  v }
pub fn main() -> i32 { let o = Some(mkv(1i64))
  match o { Some(w) => { let mut x = w
    x.free() }, None => {}, }
  match o { Some(w) => print_i64(w.get(0usize)), None => {}, }
  0i32 }
