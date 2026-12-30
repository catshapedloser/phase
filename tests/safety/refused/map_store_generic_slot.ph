// refused: E_BORROW_ALIAS
use std::collections::VecI64;
fn put<T>(slot: &mut T, x: T) { *slot = x }
pub fn main() -> i32 { let mut v = VecI64::new()
  v.push(3i64)
  let c = [1i64; 4]
  let mut p = &c[0usize..4usize]
  put(&mut p, v.as_slice())
  v.free()
  print_i64(p[0])
  0i32 }
