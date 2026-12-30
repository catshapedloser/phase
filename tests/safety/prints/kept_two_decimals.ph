// prints: 100000000000000000000.00 0.00 0.12 2.67 -1.50
// fixed: f6724d7 a fraction in a text is exact at every size
fn main() -> i32 {
  let big: f64 = 100000000000000000000.0
  let tiny: f64 = -0.0000001
  let eighth: f64 = 0.125
  let near: f64 = 2.675
  let minus: f64 = -1.5
  println("{big} {tiny} {eighth} {near} {minus}")
  return 0
}
