// refused: E_REGION_ESCAPE
fn f() -> &i64 { let x = 4; let h = [&x]; h[0] }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
