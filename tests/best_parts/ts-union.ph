// Java, C# | a list of different things behind one word (dyn)
// prints: 13
trait Area { fn area(&self) -> i64; }
struct A { w: i64 }
struct B { s: i64 }
impl Area for A { fn area(&self) -> i64 { self.w } }
impl Area for B { fn area(&self) -> i64 { self.s * self.s } }
fn main() -> i32 { let xs: [&dyn Area; 2] = [&A(4), &B(3)]; let mut t = 0; for x in xs { t += x.area() } println("{t}"); 0 }
