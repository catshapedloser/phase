// refused: E_DUPLICATE_NAME
struct P { x: i64 }
struct P { y: i64 }
pub fn main() -> i32 {
  print_i64(1)
  0i32
}
