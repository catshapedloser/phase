// refused: E_TYPE_MISMATCH
enum M { F, S }
struct P { x: i64 }
pub fn main() -> i32 {
  let m = P { x: 1 }; match m { M::F => print_i64(1), M::S => print_i64(2) }
  0i32
}
