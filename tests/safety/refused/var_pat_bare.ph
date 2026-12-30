// refused: E_TYPE_MISMATCH
enum M { F, S(i64) }
pub fn main() -> i32 {
  let m = M::S(1); match m { M::S => print_i64(1), M::F(q) => print_i64(q) }
  0i32
}
