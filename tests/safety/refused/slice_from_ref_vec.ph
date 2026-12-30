// refused: E_REGION_ESCAPE
use std::collections::VecI64;
struct Keep { s: &[i64] }
fn grab(v: &mut VecI64, k: &mut Keep) { k.s = v.as_slice() }
pub fn main() -> i32 { region q { let z = alloc<i64>(1) in q
  let mut v = VecI64::new()
  v.push(5i64)
  let mut k = Keep(z)
  grab(&mut v, &mut k)
  v.free()
  print_i64(k.s[0usize]) }
  0i32 }
