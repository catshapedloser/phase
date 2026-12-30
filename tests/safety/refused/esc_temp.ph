// refused: E_REGION_ESCAPE
fn f() -> &i64 { &5 }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
