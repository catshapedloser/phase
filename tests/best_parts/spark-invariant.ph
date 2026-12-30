// Ada SPARK, Dafny | a loop that keeps its promise at every step
// prints: 10
fn main() -> i32 {
  let xs = [1, 2, 3, 4]
  let mut s = 0
  for i in 0..4 { invariant s >= 0; s += xs[i] }
  println("{s}")
  0
}
