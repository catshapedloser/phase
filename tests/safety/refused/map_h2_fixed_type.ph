// refused: E_TYPE_MISMATCH
fn grow<T>(x: &T) -> &[i64; 100] { x }
pub fn main() -> i32 { let a = 7i64
  print_i64(grow(&a)[90])
  0i32 }
