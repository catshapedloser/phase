// refused: E_TYPE_MISMATCH
fn f(n: i64) -> i64 requires n { n }
pub fn main() -> i32 {
  print_i64(f(3))
  0i32
}
