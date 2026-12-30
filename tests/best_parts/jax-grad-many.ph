// JAX, Enzyme | slopes of a function of many numbers
// prints: 2 4 6
fn main() -> i32 {
  region r {
    let mut w = alloc<f64>(3) in r
    w[0] = 1.0
    w[1] = 2.0
    w[2] = 3.0
    let (y, g) = grad(|w| w[0] * w[0] + w[1] * w[1] + w[2] * w[2], w)
    println("{g[0] as i64} {g[1] as i64} {g[2] as i64}")
  }
  0
}
