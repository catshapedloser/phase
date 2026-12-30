// prints: 1
fn go(p: &mut [i64], q: &mut [i64]) -> i64 { p[0] = 1i64
  q[0] = 5i64
  p[0] }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(go(&mut a[0usize..8usize], &mut a[8usize..16usize])) }
  0i32 }
