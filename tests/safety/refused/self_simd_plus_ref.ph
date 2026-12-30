// refused: E_TYPE_MISMATCH
// A reference to four numbers is not four numbers.
pub fn main() -> i32 {
  let v = i32x4::splat(1i32)
  let w = v + &v
  print_i64(w.reduce_add() as i64)
  0i32
}
