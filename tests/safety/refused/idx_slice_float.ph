// refused: E_TYPE_MISMATCH
fn g(s: &[i64], i: f64) -> i64 { s[i] }
pub fn main() -> i32 {
  let xs = [10, 20, 30]; print_i64(g(&xs, 1.0))
  0i32
}
