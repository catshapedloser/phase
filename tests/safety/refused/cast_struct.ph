// refused: E_TYPE_MISMATCH
struct P { x: i64 }
pub fn main() -> i32 {
  let p = P { x: 1 }; let x = p as i64; print_i64(x)
  0i32
}
