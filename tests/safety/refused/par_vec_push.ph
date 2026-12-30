// refused: E_PAR_ALIAS
use std::collections::VecI64;
fn main() -> i32 { let mut v = VecI64::new()
  par for i in 0..100000 { v.push(1i64) }
  print_i64(v.len as i64)
  0i32 }
