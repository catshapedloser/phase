// refused: E_TYPE_MISMATCH
fn swap_type<T, U>(x: &T, y: &U) -> &U { x }
pub fn main() -> i32 { let a = 5u8
  let b = 6i64
  print_i64(*swap_type(&a, &b))
  0i32 }
