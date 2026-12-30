// refused: E_NOT_CALLABLE
fn f(g: i64) -> i64 { g(1) }
pub fn main() -> i32 {
  print_i64(f(3))
  0i32
}
