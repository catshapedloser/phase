// refused: E_REGION_ESCAPE
fn find() -> Option<&i64> { let a = [4i64, 5i64]
  Some(&a[1]) }
pub fn main() -> i32 { match find() { Some(p) => print_i64(*p), None => print_i64(0i64) }
  0i32 }
