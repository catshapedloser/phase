// prints: 4
struct P { v: i64 } impl P { fn g(&self) -> &i64 { &self.v } } fn idp(p: &P) -> &P { p } fn f(p: &P) -> &i64 { idp(p).g() }
pub fn main() -> i32 {
  let p = P { v: 4 }; print_i64(*f(&p))
  0i32
}
