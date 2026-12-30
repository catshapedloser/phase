// stops: aliasing mutable borrows: arguments overlap
fn go<T: Copy>(p: &mut [i64], q: &mut [i64], x: T, y: i64) -> i64 { p[0] = 1i64
  q[0] = y
  p[0] }
fn run(a: &mut [i64], k: usize) -> i64 { go(&mut a[0usize..8usize], &mut a[k..(k+8usize)], 1i32, 5i64) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(run(a, 0usize)) }
  0i32 }
