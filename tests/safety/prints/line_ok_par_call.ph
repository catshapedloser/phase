// prints: 397 0 0
fn f(a: i64, b: i64) -> i64 {
  let x = h(a
    - b,
    -b)
  x
}
fn h(a: i64, b: i64) -> i64 {
  a * 100 + b
}
fn g(a: bool, b: bool) -> bool {
  a && b
}
pub fn main() -> i32 {
  print_i64(f(7, 3))
  if g(true, false) { print_i64(1) } else { print_i64(0) }
  if g(false, true) { print_i64(1) } else { print_i64(0) }
  0
}
