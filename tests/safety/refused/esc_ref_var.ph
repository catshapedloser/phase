// refused: E_REGION_ESCAPE
fn f() -> &i64 { let x = 42; let r = &x; r }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
