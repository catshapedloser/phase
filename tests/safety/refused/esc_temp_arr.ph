// refused: E_REGION_ESCAPE
fn f() -> &[i64] { &[1, 2, 3] }
pub fn main() -> i32 {
  print_i64(f()[1])
  0i32
}
