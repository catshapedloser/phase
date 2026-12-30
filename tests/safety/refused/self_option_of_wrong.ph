// refused: E_TYPE_MISMATCH
// What is inside an Option counts, also when it is a plain number.
struct S { x: i64 }
pub fn main() -> i32 {
  let s: Option<S> = Some(3)
  print_i64(1)
  0i32
}
