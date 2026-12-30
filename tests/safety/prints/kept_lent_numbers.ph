// prints: 49 0.06 799 30 253
// fixed: a single number can be lent out for writing
struct Count { n: &mut usize, tag: i64 }
fn inc(p: &mut usize, by: usize) -> bool { *p = *p + by
  *p += 1
  *p > 5 }
fn both(p: &mut i32, q: &mut f64) { let k = *p * 2
  *p = k * *p
  *q = *q / 2.0
  again(p) }
fn again(p: &mut i32) { *p -= 1 }
fn main() {
  let mut i = 0usize
  let more = inc(&mut i, 2)
  let mut a = [10i32, 20, 30]
  if inc(&mut i, 1) || more { println("{i}") }
  let mut j: i32 = 5
  let mut z = 1.0 / 4.0
  both(&mut j, &mut z)
  both(&mut a[1], &mut z)
  println("{j} {z} {a[1]} {a[2]}")
  let mut u = 250u8
  for k in 0..3 { small(&mut u) }
  println("{u}")
}
fn small(p: &mut u8) { *p = *p + 1u8 }
