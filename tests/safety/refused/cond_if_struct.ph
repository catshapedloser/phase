// refused: E_TYPE_MISMATCH
struct P { x: i64 }
pub fn main() -> i32 {
  let p = P { x: 1 }; if p { print_i64(1) }
  0i32
}
