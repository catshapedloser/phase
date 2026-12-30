// refused: E_UNREACHABLE_ARM
// Nothing gets past `_`.
fn main() { let x = 5i64
  print_i64(match x { _ => 1i64, 5 => 2i64 }) }
