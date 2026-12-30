// prints: 7
fn put<T>(slot: &mut T, x: T) { *slot = x }
pub fn main() -> i32 { let c = [1i64; 4]
  let d = [7i64; 4]
  let mut p = &c[0usize..4usize]
  put(&mut p, &d[0usize..4usize])
  print_i64(p[0])
  0i32 }
