// refused: E_REGION_ESCAPE
struct P { v: i64 } impl P { fn g(&self) -> &i64 { &self.v } }
pub fn main() -> i32 {
  let mut r = &0i64; for i in 0..3 { r = P { v: i }.g() }; print_i64(*r)
  0i32
}
