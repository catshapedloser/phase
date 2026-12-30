// refused: E_TYPE_MISMATCH
fn f<T>(x: T) -> i64 { x }
pub fn main() -> i32 {
  print_i64(f(true))
  0i32
}
