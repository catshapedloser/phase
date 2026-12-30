// refused: E_TYPE_MISMATCH
fn f<T>(x: T) -> i64 { let a = [1, 2, 3]; a[x] }
pub fn main() -> i32 {
  print_i64(f(1.5))
  0i32
}
