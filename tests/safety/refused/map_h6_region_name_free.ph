// refused: E_REGION_ESCAPE
use std::collections::VecI64;
fn pick<@r, @s>(a: &[i64]@r, b: &[i64]@s) -> &[i64]@r { b }
pub fn main() -> i32 { let a = [1i64; 4]
  let mut v = VecI64::new()
  v.push(3i64)
  let p = pick(&a[0usize..4usize], v.as_slice())
  v.free()
  print_i64(p[0])
  0i32 }
