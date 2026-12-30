// refused: E_TYPE_MISMATCH
fn same<T>(a: T, b: T) -> T { a }
pub fn main() -> i32 {
  print_i64(same(1, 2.5))
  0i32
}
