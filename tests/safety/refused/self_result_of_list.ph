// refused: E_TYPE_MISMATCH
// A list is no number, also inside a Result.
pub fn main() -> i32 {
  let li = [1, 2, 3]
  let r: Result<i64, i64> = Ok(li)
  print_i64(1)
  0i32
}
