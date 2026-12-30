// prints: 4
struct P { v: i64 } impl P { fn g(&self) -> &i64 { &self.v } }
pub fn main() -> i32 {
  print_i64(*P { v: 4 }.g())
  0i32
}
