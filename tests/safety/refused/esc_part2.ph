// refused: E_REGION_ESCAPE
fn f() -> &[i64] { let a = [1, 2, 3]; &a[0..2] }
pub fn main() -> i32 {
  print_i64(f()[0])
  0i32
}
