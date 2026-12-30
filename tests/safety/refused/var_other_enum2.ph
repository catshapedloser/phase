// refused: E_TYPE_MISMATCH
enum M { F, S }
enum N { F, S }
pub fn main() -> i32 {
  let m = M::F; match m { N::F => print_i64(1), N::S => print_i64(2) }
  0i32
}
