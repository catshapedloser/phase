// refused: E_BORROW_ALIAS
fn go(p: &mut [i64], q: &mut [i64]) -> i64 { p[0] = 1i64
  q[0] = 5i64
  p[0] }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  let x = &mut a[0usize..8usize]
  let y = &mut a[0usize..8usize]
  print_i64(go(x, y)) }
  0i32 }
