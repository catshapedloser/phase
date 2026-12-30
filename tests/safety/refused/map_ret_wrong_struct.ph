// refused: E_REGION_ESCAPE
struct P { v: &[i64] }
fn mk<@r, @s>(a: &[i64]@r, b: &[i64]@s) -> &[i64]@r { let p = P(b)
  p.v }
pub fn main() -> i32 { 0i32 }
