// refused: E_MODE_MISMATCH
use std::collections::VecI64;
fn run(f: fn(&[i64]), a: &[i64]) { f(a) }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut v = VecI64::new()
  v.push(3i64)
  let mut p = &c[0usize..4usize]
  let pp = &mut p
  run(|x| { *pp = x }, v.as_slice())
  v.free()
  print_i64(p[0])
  0i32 }
