// C++ | your own + for your own types
// prints: 4 6
struct P { x: i64, y: i64 }
impl Add for P { fn add(self, o: P) -> P { P(self.x + o.x, self.y + o.y) } }
let p = P(1, 2) + P(3, 4)
println("{p.x} {p.y}")
