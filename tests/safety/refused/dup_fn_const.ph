// refused: E_DUPLICATE_NAME
fn k() -> i64 { 1 }
const k: i64 = 2
pub fn main() -> i32 {
  print_i64(k())
  0i32
}
