// prints: 20 10 30 1
// The same while constants are worked out, also with the constant declared further down.
const fn kind(n: i64) -> i64 { match n { LIMIT => 10i64, -2 => 30i64, _ => 20i64 } }
const X: i64 = kind(5i64)
const Y: i64 = kind(4i64)
const Z: i64 = kind(-2i64)
const LIMIT: i64 = 4i64
fn main() { print_i64(X)
  print_i64(Y)
  print_i64(Z)
  print_i64(match 10i64 { Y => 1i64, X => 2i64, _ => 3i64 }) }
