// refused: E_BORROW_ALIAS
use std::collections::VecI64;
pub fn main() -> i32 { let mut v = VecI64::new()
  v.push(1i64)
  let base = [2i64; 4]
  let mut p: &[i64] = &base[0usize..4usize]
  for i in 0i64..2i64 {
    if i == 1i64 { v.free() }
    print_i64(p[0])
    p = v.as_slice() }
  0i32 }
