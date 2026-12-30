// Ada SPARK, Dafny | a broken promise is refused before it runs
// refused: E_BROKEN
fn clamp(x: i64) -> i64 ensures result <= 10 { if x > 10 { 11 } else { x } }
println("{clamp(99)}")
