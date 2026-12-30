// refused: E_DUPLICATE_NAME
fn f(a: i64, a: i64) -> i64 { a }
pub fn main() -> i32 {
  print_i64(f(1, 2))
  0i32
}
