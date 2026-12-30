// refused: E_TYPE_MISMATCH
fn f<T>(x: T) -> i64 { if x { 1 } else { 2 } }
pub fn main() -> i32 {
  print_i64(f(3))
  0i32
}
