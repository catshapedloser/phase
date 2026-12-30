// refused: E_TYPE_MISMATCH
fn f(c: bool) -> i64 { if c { 1 } else { 2.5 } }
pub fn main() -> i32 {
  print_i64(f(true))
  0i32
}
