// stops: ensures contract failed
fn half(x: i64) -> i64 ensures result * 2 == x { x / 2 }
println("{half(8)}")
println("{half(9)}")
