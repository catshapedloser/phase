// refused: E_BORROW_ALIAS
fn go(p: &mut [i64], q: &mut [i64], n: usize) { par for i in 0..n { p[i] = q[i] + 1i64 } }
fn main() -> i32 { region r { let a = alloc<i64>(4096) in r
  go(&mut a[0usize..2000usize], &mut a[1usize..2001usize], 2000usize) }
  0i32 }
