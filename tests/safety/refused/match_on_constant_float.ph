// refused: E_TYPE_MISMATCH
// A pattern can't compare fractions, so a constant that holds one is refused there.
const PI: f64 = 3.5
fn main() { let x = 1.0
  print_i64(match x { PI => 1i64, _ => 2i64 }) }
