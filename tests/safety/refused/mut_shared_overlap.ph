// refused: E_BORROW_ALIAS
fn go(p: &mut [i64], q: &[i64]) -> i64 { let x = q[0]
  p[0] = x + 1i64
  q[0] }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(go(&mut a[0usize..8usize], &a[0usize..8usize])) }
  0i32 }
