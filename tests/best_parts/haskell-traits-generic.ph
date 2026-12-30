// Haskell, Rust | one function for every type that has the word
// prints: 12 9
trait Area { fn area(self) -> i64; }
copy struct Box2 { w: i64, h: i64 }
copy struct Sq { s: i64 }
impl Area for Box2 { fn area(self) -> i64 { self.w * self.h } }
impl Area for Sq { fn area(self) -> i64 { self.s * self.s } }
fn ask_it<T: Area>(x: T) -> i64 { x.area() }
println("{ask_it(Box2(3, 4))} {ask_it(Sq(3))}")
