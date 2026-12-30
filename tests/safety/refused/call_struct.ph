// refused: E_NOT_CALLABLE
struct P { x: i64 }
pub fn main() -> i32 {
  let p = P { x: 1 }; print_i64(p(1))
  0i32
}
