// stops: non-exhaustive match
// No arm takes 3. Going on with some other value would be a wrong answer.
fn small(n: i64) -> bool { match n { 1 => true, 2 => false } }
fn main() { if small(1i64) { print_i64(1i64) }
  if small(3i64) { print_i64(2i64) }
  print_i64(3i64) }
