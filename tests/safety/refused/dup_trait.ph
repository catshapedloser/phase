// refused: E_DUPLICATE_NAME
trait T { fn a(&self) -> i64; }
trait T { fn b(&self) -> i64; }
pub fn main() -> i32 {
  print_i64(1)
  0i32
}
