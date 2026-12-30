// refused: E_REGION_ESCAPE
fn f() -> &i64 { let r = { let x = 42; &x }
r }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
