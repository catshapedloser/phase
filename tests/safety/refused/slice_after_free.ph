// refused: E_BORROW_ALIAS
use std::collections::VecI64;
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let s = v.as_slice()
  v.free()
  print_i64(s[0usize])
  0i32
}
