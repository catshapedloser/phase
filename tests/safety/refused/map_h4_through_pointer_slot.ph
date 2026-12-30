// refused: E_BORROW_ALIAS
use std::collections::VecI64;
pub fn main() -> i32 { let mut v = VecI64::new()
  v.push(3i64)
  let c = [1i64; 4]
  let mut t = [&c[0usize..4usize], &c[0usize..4usize]]
  let q = &mut t[0usize..2usize]
  q[1] = v.as_slice()
  v.free()
  print_i64(t[1][0])
  0i32 }
