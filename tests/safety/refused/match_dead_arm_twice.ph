// refused: E_UNREACHABLE_ARM
// The second 5 could never run.
fn main() { let x = 5i64
  print_i64(match x { 5 => 1i64, 5 => 3i64, _ => 2i64 })
  let b = true
  print_i64(match b { true => 1i64, false => 0i64 }) }
