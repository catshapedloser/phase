// refused: E_PAR_EXIT
fn g(i: i64) -> Option<i64> { Some(i) } fn f() -> Option<i64> { par for i in 0..4 { let x = g(i)?; print_i64(x) }
Some(1) }
pub fn main() -> i32 {
  print_i64(1)
  0i32
}
