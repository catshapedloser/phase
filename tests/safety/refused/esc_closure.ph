// refused: E_REGION_ESCAPE
fn f() -> &i64 { let g = |x| x + 1i64; let y = g(3); &y }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
