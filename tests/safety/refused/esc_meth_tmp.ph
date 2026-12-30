// refused: E_REGION_ESCAPE
struct P { v: i64 } impl P { fn g(&self) -> &i64 { &self.v } } fn f() -> &i64 { P { v: 4 }.g() }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
