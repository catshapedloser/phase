// refused: E_BORROW_ALIAS
fn go(a: &mut [i64], k: usize, j: usize) { let l = &mut a[0usize..k]
  let r = &mut a[j..8usize]
  l[0] = 1i64
  r[0] = 2i64
  l[0] = 4i64 }
pub fn main() -> i32 { let mut a = [0i64; 8]
  go(&mut a[0usize..8usize], 3usize, 0usize)
  print_i64(a[0])
  0i32 }
