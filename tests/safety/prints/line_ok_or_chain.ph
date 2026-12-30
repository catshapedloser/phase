// prints: 10 1 1
fn f(a: i64, b: i64) -> i64 {
  a + b
}
fn g(a: bool, b: bool) -> bool {
  let x = a
    && b
    || same(b)
    || a && !b
  x
}
fn same(a: bool) -> bool {
  a
}
pub fn main() -> i32 {
  print_i64(f(7, 3))
  if g(true, false) { print_i64(1) } else { print_i64(0) }
  if g(false, true) { print_i64(1) } else { print_i64(0) }
  0
}
