// Ruby | hand a block of code to your own function
// prints: 6
fn times(n: i64, f: fn(i64) -> i64) -> i64 {
  let mut s = 0
  for i in 0..n { s += f(i) }
  s
}
println("{times(3, |i| i * 2)}")
