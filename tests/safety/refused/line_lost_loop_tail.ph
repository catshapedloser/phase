// refused: E_UNUSED_VALUE
fn f(a: i64, b: i64) -> i64 {
  let mut s = 0
  for i in 0..b {
    s = s
      - i
  }
  s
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
