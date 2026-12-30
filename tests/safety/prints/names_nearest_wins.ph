// prints: 500 10 15 15 7 40
// The nearest name wins. A function handed in as `step` was once ignored when the program had a `step`
// of its own, and a closure read the constant instead of the variable.
const WIDTH: i64 = 3i64
fn step(x: i64) -> i64 { x + 1i64 }
fn twice(step: fn(i64) -> i64, x: i64) -> i64 { step(step(x)) }
fn five() -> i64 { let mut a = 0i64
  while a * a < 25i64 { a = a + 1i64 }
  a }
fn by_five() -> i64 { let by = five()
  let step = |x| x * by
  step(2i64) }
fn main() {
  println(twice(|x| x * 10i64, five()))
  println(by_five())
  let WIDTH = five()
  let wide = |x| x * WIDTH
  println(wide(3i64))
  let step = five()
  let steps = |x| x * step
  println(steps(3i64))
  let both = |x| step(x) - 1i64 + step
  println(both(2i64))
  let min = |x| x * WIDTH
  println(min(8i64))
}
