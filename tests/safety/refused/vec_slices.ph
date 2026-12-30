// refused: E_BORROW_ALIAS
use std::collections::VecI64;
fn go(p: &mut VecI64, q: &[i64]) -> i64 { for i in 0i64..1000i64 { p.push(i) }
  q[0] }
fn main() -> i32 { let mut v = VecI64::new()
  v.push(3i64)
  print_i64(go(&mut v, v.as_slice()))
  0i32 }
