// refused: E_REGION_ESCAPE
struct Q { y: i64 }
struct P { x: Q }
fn f() -> &i64 {
  let p = P { x: Q { y: 4 } };
  let r = &p.x.y
  r
}
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
