// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
fn steal(o: &Option<VecI64>) { match *o { Some(w) => { let mut x = w
    x.free() }, None => {}, } }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let o = Some(v)
  steal(&o)
  match o { Some(w) => print_i64(w.get(0usize)), None => {}, }
  0i32 }
