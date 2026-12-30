// refused: E_REGION_ESCAPE
fn id(a: &i64) -> &i64 { a } fn f(k: i64) -> &i64 { id(&(k + 1)) }
pub fn main() -> i32 {
  print_i64(*f(3))
  0i32
}
