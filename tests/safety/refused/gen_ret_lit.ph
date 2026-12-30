// refused: E_TYPE_MISMATCH
fn f<T>(x: T) -> T { 1 }
pub fn main() -> i32 {
  print_f64(f(2.5))
  0i32
}
