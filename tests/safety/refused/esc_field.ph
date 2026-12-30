// refused: E_REGION_ESCAPE
struct P { x: i64 }
fn f() -> &i64 { let p = P { x: 4 }
&p.x }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
