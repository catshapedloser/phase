// refused: E_REGION_ESCAPE
fn g() -> i64 { 7 }
fn f() -> &i64 { &g() }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
