// refused: E_TYPE_MISMATCH
enum M { F, S(i64) }
pub fn main() -> i32 {
  let m = M::S; match m { M::S(x) => print_i64(x), M::F => print_i64(2) }
  0i32
}
