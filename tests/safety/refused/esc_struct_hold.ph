// refused: E_REGION_ESCAPE
struct R { r: &i64 }
fn f() -> &i64 { let x = 4; let h = R { r: &x }
h.r }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
