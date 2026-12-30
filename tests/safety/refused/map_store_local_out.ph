// refused: E_REGION_ESCAPE
fn put(o: &mut Option<&[i64]>) { let a = [1i64; 4]
  *o = Some(&a[0usize..4usize]) }
pub fn main() -> i32 { 0i32 }
