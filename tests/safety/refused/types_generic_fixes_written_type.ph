// refused: E_TYPE_MISMATCH
fn same<T: Copy>(x: T) -> T { let y: T = 5i64
  y }
pub fn main() -> i32 { print_f64(same(5.0f64))
  0i32 }
