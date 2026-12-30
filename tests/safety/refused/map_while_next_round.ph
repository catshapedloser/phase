// refused: E_BORROW_ALIAS
use std::collections::VecI64;
pub fn main() -> i32 { let c = [1i64; 4]
  let mut v = VecI64::new()
  v.push(3i64)
  let mut p = &c[0usize..4usize]
  let mut i = 0i64
  while i < 3i64 { i += 1i64
    if i == 2i64 { v.free()
      print_i64(p[0])
      break }
    if i == 1i64 { p = v.as_slice()
      continue } }
  0i32 }
