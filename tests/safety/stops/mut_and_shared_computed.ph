// stops: aliasing mutable borrows: arguments overlap
fn go(p: &mut [i64], q: &[i64]) -> i64 { let mut s = 0i64
  for i in 0usize..8usize { p[0] = p[0] + 1i64
    s = s + q[0] }
  s }
fn run(a: &mut [i64], k: usize) -> i64 { go(&mut a[0usize..8usize], &a[k..(k+8usize)]) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  a[0] = 0i64
  print_i64(run(a, 0usize)) }
  0i32 }
