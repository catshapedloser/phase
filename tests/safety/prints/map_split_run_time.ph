// prints: 1 2
fn go(a: &mut [i64], k: usize) { let l = &mut a[0usize..k]
  let r = &mut a[k..a.len]
  l[0] = 1i64
  r[0] = 2i64
  l[0] = l[0] * 1i64 }
pub fn main() -> i32 { let mut a = [0i64; 8]
  go(&mut a[0usize..8usize], 3usize)
  print_i64(a[0])
  print_i64(a[3])
  0i32 }
