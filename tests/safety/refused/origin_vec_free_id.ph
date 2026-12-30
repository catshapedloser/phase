// refused: E_BORROW_ALIAS
use std::collections::{VecI64};
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 { let mut v = VecI64::new()
  for i in 0usize..1000usize { v.push(6i64) }
  let s = id(v.as_slice())
  v.free()
  let mut w = VecI64::new()
  for i in 0usize..1000usize { w.push(9i64) }
  print_i64(s[0usize])
  w.free()
  0i32
}
