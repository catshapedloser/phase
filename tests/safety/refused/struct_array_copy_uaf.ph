// refused: E_USE_AFTER_MOVE
use std::collections::VecI64;
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  let mut arr = [v, v]
  arr[0].free()
  print_i64(arr[1].get(0usize))
  0i32
}
