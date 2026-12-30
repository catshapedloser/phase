// refused: E_BORROW_ALIAS
fn go(a: &mut [i64], b: &mut [i64]) { let mut p = &mut b[0usize..100000usize]
  for r in 0usize..2usize {
    par for i in 0usize..100000usize { p[i] = a[99999usize - i] }
    p = &mut a[0usize..100000usize] } }
pub fn main() -> i32 { region r { let a: &mut [i64] = alloc<i64>(100000usize) in r
  let b: &mut [i64] = alloc<i64>(100000usize) in r
  for i in 0usize..100000usize { a[i] = i as i64 }
  go(a, b)
  let mut bad = 0i64
  for i in 0usize..100000usize { if a[i] != (99999usize - i) as i64 { bad = bad + 1i64 } }
  print_i64(bad) }
  0i32 }
