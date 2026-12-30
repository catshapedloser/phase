// refused: E_UNKNOWN_FIELD
fn f<T>(x: T) -> i64 { x.foo }
pub fn main() -> i32 {
  print_i64(f(1.5))
  0i32
}
