// refused: E_REGION_ESCAPE
struct P { x: i64, y: i64 }
fn f() -> &i64 {
  let p = P { x: 4, y: 5 };
  let r = &p.x
  return r
}
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
