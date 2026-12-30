// refused: E_REGION_ESCAPE
struct P { x: i64 }
fn f(p: P) -> &i64 {
  return &p.x
}
pub fn main() -> i32 {
  print_i64(*f(P { x: 4 }))
  0i32
}
