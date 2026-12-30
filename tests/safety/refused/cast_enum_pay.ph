// refused: E_TYPE_MISMATCH
enum E { A(i64), B }
pub fn main() -> i32 {
  let p = E::B as i64; print_i64(p)
  0i32
}
