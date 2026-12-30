// refused: E_TYPE_MISMATCH
enum M { F, S }
pub fn main() -> i32 {
  let m = 1; match m { M::F => print_i64(1), M::S => print_i64(2) }
  0i32
}
