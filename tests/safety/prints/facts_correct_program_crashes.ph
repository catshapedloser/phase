// prints: 8
fn find(a: &[i64], b: &[i64], x: i64) -> i64 { let mut v = 7usize
  for i in 0usize..4usize { if a[i] != x { continue }
    v = i }
  b[v] }
pub fn main() -> i32 { let a = [1i64, 2i64, 3i64, 4i64]
  let b = [1i64, 2i64, 3i64, 4i64, 5i64, 6i64, 7i64, 8i64]
  print_i64(find(&a[0usize..4usize], &b[0usize..8usize], 9i64))
  0i32 }
