// refused: E_REGION_ESCAPE
fn f() -> &mut i64 { let mut x = 42; &mut x }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
