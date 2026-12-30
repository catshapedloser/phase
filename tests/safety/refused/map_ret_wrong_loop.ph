// refused: E_REGION_ESCAPE
fn mk<@r, @s>(a: &[i64]@r, b: &[i64]@s) -> &[i64]@r { let mut x = a
  let mut y = b
  for i in 0i64..4i64 { let t = x
    x = y
    y = t }
  x }
pub fn main() -> i32 { 0i32 }
