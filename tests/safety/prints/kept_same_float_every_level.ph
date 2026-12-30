// prints: 840636389596 144041989306
// fixed: 4f0d1cc the same float answer at every optimization level
fn main() -> i32 {
  let mut x: f64 = 0.3
  for i in 0usize..300usize { x = 3.9 * x * (1.0 - x) }
  print_i64((x * 1000000000000.0) as i64)
  let mut s: f64 = 0.0
  let mut y: f64 = 0.1
  for i in 0usize..1000usize {
    y = y * 1.7 + 0.3
    if y > 2.0 { y = y - 2.0 }
    s = s + y * y * 0.37 - y / 3.0
  }
  print_i64((s * 1000000000.0) as i64)
  return 0
}
