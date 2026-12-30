// stops: aliasing mutable borrows: arguments overlap
fn go(p: &mut [i64], q: &mut [i64]) -> i64 { p[0] = 1i64
  q[0] = 5i64
  p[0] }
fn run(a: &mut [i64], k: usize) -> i64 { let f = |p, q| go(p, q)
  f(&mut a[0usize..8usize], &mut a[k..(k+8usize)]) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(run(a, 0usize)) }
  0i32 }
