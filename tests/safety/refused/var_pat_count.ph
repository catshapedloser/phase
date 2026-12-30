// refused: E_TYPE_MISMATCH
enum M { F, S(i64) }
pub fn main() -> i32 {
  let m = M::S(1); match m { M::S(x, y) => print_i64(y), M::F => print_i64(2) }
  0i32
}
