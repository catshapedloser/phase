// refused: E_UNREACHABLE_ARM
// `t` in a pattern is a new name, not the variable above it. It took every value, silently.
fn main() { let x = 5i64
  let t = 7i64
  print_i64(match x { t => 1i64, _ => 2i64 }) }
