// refused: E_BORROW_ALIAS
pub fn main() -> i32 { region r { let a: &mut [i64] = alloc<i64>(100000usize) in r
  let b: &mut [i64] = alloc<i64>(4usize) in r
  for i in 0usize..100000usize { a[i] = i as i64 }
  let mut p = &mut b[0usize..4usize]
  let pp = &mut p
  *pp = &mut a[0usize..100000usize]
  par for i in 0usize..100000usize { p[i] = a[99999usize - i] }
  let mut bad = 0i64
  for i in 0usize..100000usize { if a[i] != (99999usize - i) as i64 { bad = bad + 1i64 } }
  print_i64(bad) }
  0i32 }
