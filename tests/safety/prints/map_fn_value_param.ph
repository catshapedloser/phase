// prints: 7
fn mx<copy T>(a: &[T], d: T, gt: fn(T, T) -> bool) -> T { let mut m = d
  for i in 0usize..a.len { if gt(a[i], m) { m = a[i] } }
  m }
pub fn main() -> i32 { let a = [3i64, 7i64, 1i64]
  print_i64(mx(&a[0usize..3usize], 0i64, |x, y| x > y))
  0i32 }
