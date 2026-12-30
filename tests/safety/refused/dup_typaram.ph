// refused: E_DUPLICATE_NAME
fn f<T, T>(a: T) -> i64 { 1 }
pub fn main() -> i32 {
  print_i64(f(1))
  0i32
}
