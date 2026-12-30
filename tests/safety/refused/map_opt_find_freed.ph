// refused: E_BORROW_ALIAS
use std::collections::VecI64;
fn first(a: &[i64]) -> Option<&i64> { Some(&a[0]) }
pub fn main() -> i32 { let mut v = VecI64::new()
  v.push(3i64)
  let o = first(v.as_slice())
  v.free()
  match o { Some(p) => print_i64(*p), None => {} }
  0i32 }
