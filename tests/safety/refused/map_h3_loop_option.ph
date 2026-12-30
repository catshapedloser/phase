// refused: E_BORROW_ALIAS
use std::collections::VecI64;
pub fn main() -> i32 { let mut v = VecI64::new()
  v.push(3i64)
  let mut o: Option<&[i64]> = None
  for i in 0i64..2i64 { if i == 1i64 { v.free() }
    match o { Some(s) => print_i64(s[0]), None => {} }
    o = Some(v.as_slice()) }
  0i32 }
