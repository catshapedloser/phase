// refused: E_UNKNOWN_FIELD
fn h(x: i64) -> i64 { x }
pub fn main() -> i32 {
  let g = h; let m = g.foo; print_i64(1)
  0i32
}
