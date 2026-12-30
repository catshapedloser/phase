// refused: E_BORROW_ALIAS
use std::collections::VecI64;
struct T { a: &[i64], b: &[i64] }
fn turn(t: &mut T) { let x = t.a
  t.a = t.b
  t.b = x }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut v = VecI64::new()
  v.push(3i64)
  let mut t = T(&c[0usize..4usize], v.as_slice())
  turn(&mut t)
  v.free()
  print_i64(t.a[0])
  0i32 }
