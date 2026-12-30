// refused: E_TYPE_MISMATCH
fn u() -> () { }
pub fn main() -> i32 {
  if u() { print_i64(1) }
  0i32
}
