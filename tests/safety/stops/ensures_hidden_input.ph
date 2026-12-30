// stops: ensures contract failed
fn up(x: i64) -> i64 ensures result >= x { let y = x - 1
  let x = 0
  if y > x { return y }
  x }
println("{up(9)}")
