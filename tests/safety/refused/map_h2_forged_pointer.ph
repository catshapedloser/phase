// refused: E_TYPE_MISMATCH
fn swap_type<T, U>(x: &T, y: &U) -> &U { x }
pub fn main() -> i32 { let address = 4096usize
  let n = 6i64
  let r = &n
  print_i64(**swap_type(&address, &r))
  0i32 }
