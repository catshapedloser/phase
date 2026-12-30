// Ada SPARK, Dafny | calling it wrongly is refused before it runs
// refused: E_
fn seat(n: i64) -> i64 requires n >= 0 && n < 100 { n }
println("{seat(500)}")
