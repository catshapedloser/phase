// refused: E_REGION_ESCAPE
struct P { v: i64 } impl P { fn g(&self) -> &i64 { &self.v } } fn idp(p: &P) -> &P { p } fn f() -> &i64 { let p = P { v: 4 }
idp(&p).g() }
pub fn main() -> i32 {
  print_i64(*f())
  0i32
}
