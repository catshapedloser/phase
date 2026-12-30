// prints: 2
use std::collections::VecI64;
fn steal(v: &mut VecI64) { v.free() }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(1i64)
  steal(&mut v)
  v.push(2i64)
  print_i64(v.get(0usize))
  0i32 }
