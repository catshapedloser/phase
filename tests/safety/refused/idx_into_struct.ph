// refused: E_TYPE_MISMATCH
struct P { x: i64 }
pub fn main() -> i32 {
  let p = P { x: 1 }; print_i64(p[0])
  0i32
}
