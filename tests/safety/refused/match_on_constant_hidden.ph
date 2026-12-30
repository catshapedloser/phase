// refused: E_DUPLICATE_NAME
// With a variable of the same name, a reader could take the pattern for either.
const ONE: i64 = 1i64
fn main() { let ONE = 5i64
  let x = 5i64
  print_i64(match x { ONE => 1i64, _ => 2i64 }) }
