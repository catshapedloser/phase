// refused: E_BORROW_ALIAS
use std::collections::{VecI64};
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 { let mut v = VecI64::new()
  v.push(5i64)
  let s = id(v.as_slice())
  for i in 0usize..10000usize { v.push(6i64) }
  print_i64(s[0usize])
  v.free()
  0i32
}
