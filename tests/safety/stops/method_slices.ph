// stops: aliasing mutable borrows: arguments overlap
struct K { n: i64 }
impl K { fn go(&self, p: &mut [i64], q: &mut [i64]) -> i64 { let mut s = 0i64
  for i in 0usize..8usize { p[0] = 1i64
    q[0] = 5i64
    s = s + p[0] }
  s } }
fn run(a: &mut [i64], k: usize) -> i64 { let m = K(1i64)
  m.go(&mut a[0usize..8usize], &mut a[k..(k+8usize)]) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(run(a, 0usize)) }
  0i32 }
