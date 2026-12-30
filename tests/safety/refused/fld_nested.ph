// refused: E_UNKNOWN_FIELD
struct P { x: i64 }
pub fn main() -> i32 {
  let p = P { x: 1 }; print_i64(p.x.y)
  0i32
}
