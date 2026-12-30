// refused: E_BORROW_ALIAS
fn go(a: &mut [i64]) { let mut c = [0i64; 8]
  let mut l = &mut c[0usize..8usize]
  for i in 0usize..2usize { let k = 4usize - i * 4usize
    let r = &mut a[k..8usize]
    r[0] = 2i64
    l[0] = 4i64
    r[0] = r[0] + 1i64
    l = &mut a[0usize..k] } }
pub fn main() -> i32 { let mut a = [0i64; 8]
  go(&mut a[0usize..8usize])
  print_i64(a[0])
  0i32 }
