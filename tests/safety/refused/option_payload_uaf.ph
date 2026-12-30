// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let o: Option<VecI64> = Some(v)
  match o { Some(w) => { let mut x = w
      x.free() }, None => {} }
  match o { Some(w) => print_i64(w.get(0usize)), None => {} }
  0i32
}
