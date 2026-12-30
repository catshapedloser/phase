// Ada SPARK, Dafny | a promise the compiler checks
// prints: 10
fn clamp(x: i64) -> i64 ensures result <= 10 { if x > 10 { 10 } else { x } }
println("{clamp(99)}")
