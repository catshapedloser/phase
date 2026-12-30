// Haskell, Rust | one word, many types (traits)
// prints: 12 9
trait Area { fn area(&self) -> i64; }
struct Box2 { w: i64, h: i64 }
struct Sq { s: i64 }
impl Area for Box2 { fn area(&self) -> i64 { self.w * self.h } }
impl Area for Sq { fn area(&self) -> i64 { self.s * self.s } }
let b = Box2(3, 4)
let s = Sq(3)
println("{b.area()} {s.area()}")
