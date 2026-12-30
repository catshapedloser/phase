// refused: E_REGION_ESCAPE
struct P { x: i64 }
fn f() -> &P { let p = P { x: 4 }
&p }
pub fn main() -> i32 {
  print_i64(f().x)
  0i32
}
