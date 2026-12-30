// JAX, Enzyme | the slope of any function, worked out for you
// prints: 9 6
fn f(x: f64) -> f64 { x * x }
fn main() -> i32 { let (y, g) = grad(|x| f(x), 3.0); println("{y as i64} {g as i64}"); 0 }
