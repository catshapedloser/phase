// refused: E_BORROW_ALIAS
use std::collections::VecI64;
struct Keep { s: &[i64] }
fn view(v: &VecI64) -> Keep { Keep(v.as_slice()) }
pub fn main() -> i32 {
  let mut v = VecI64::new()
  v.push(5i64)
  let k = view(&v)
  v.free()
  print_i64(k.s[0usize])
  0i32 }
