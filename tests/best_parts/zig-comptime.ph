// Zig | work done while building
// prints: 120
fn fact(n: i64) -> i64 { if n < 2 { 1 } else { n * fact(n - 1) } }
const F: i64 = fact(5)
println("{F}")
