// refused: E_BORROW_ALIAS
use std::collections::VecI64;
fn f(a: &mut VecI64, b: &mut VecI64) { a.push(1i64)
 b.free() 
 a.push(2i64) }
pub fn main() -> i32 { let mut v = VecI64::new()
  f(&mut v, &mut v)
  0i32 }
