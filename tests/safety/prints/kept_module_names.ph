// prints: 24 21 7 5
// fixed: names of modules in the compiler written in Phase
mod shape { pub struct Box2 { pub w: i64, pub h: i64 }
  const SCALE: i64 = 2
  pub fn area(b: &Box2) -> i64 { twice(b.w * b.h) / SCALE * 2 }
  fn twice(x: i64) -> i64 { x * 2 } }
use shape::{Box2}
mod inner { pub const K: i64 = 7
  pub fn k2(x: i64) -> i64 { K * x + K } }
struct Held { twice: i64 }
fn main() { let b = Box2(3, 4)
  let h = Held(5)
  println("{shape::area(&b)} {inner::k2(2)} {inner::K} {h.twice}") }
