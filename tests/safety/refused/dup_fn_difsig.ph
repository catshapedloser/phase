// refused: E_DUPLICATE_NAME
fn h(a: i64) -> i64 { a }
fn h(a: f64) -> f64 { a }
pub fn main() -> i32 {
  print_i64(h(1))
  0i32
}
