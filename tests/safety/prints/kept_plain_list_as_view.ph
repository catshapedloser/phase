// prints: 9 2 2.50 200 7 0 5
// fixed: a view decides what the plain numbers of a list are, they used to stay i64 and were read in halves
fn sum(xs: &[i32]) -> i64 { let mut t = 0i64
  for i in 0..xs.len() { t = t + xs[i] as i64 }
  t }
fn bump(xs: &mut [i32]) { xs[0] = 9 }
fn ff(xs: &[f32]) -> f64 { xs[1] as f64 }
fn bb(xs: &[u8]) -> i64 { xs[1] as i64 }
struct P { a: &[i32] }
fn give() -> i64 { let c = [3, 4]
  let r = &c
  sum(r) }
pub fn main() -> i32 {
  let mut a = [1, 2, 3, 4]
  bump(&mut a)
  println("{a[0]} {a[1]}")
  let g = [1.5, 2.5]
  println("{ff(&g)}")
  let h = [1, 200, 3]
  println("{bb(&h)}")
  println("{give()}")
  let z = [0; 5]
  println("{sum(&z)}")
  let k: i64 = 5
  let m = [k, 2]
  println("{m[0]}")
  0 }
