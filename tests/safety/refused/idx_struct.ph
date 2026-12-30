// refused: E_TYPE_MISMATCH
struct P { x: i64 }
pub fn main() -> i32 {
  let xs = [10, 20, 30]; let p = P { x: 1 }; print_i64(xs[p])
  0i32
}
