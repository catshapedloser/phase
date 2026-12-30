// refused: E_TYPE_MISMATCH
// Two Options have no order.
pub fn main() -> i32 {
  let a: Option<i64> = Some(3)
  if a < Some(4) { print_i64(1) }
  0i32
}
