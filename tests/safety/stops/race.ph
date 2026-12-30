// stops: aliasing mutable borrows: arguments overlap
fn go(p: &mut [i64], q: &mut [i64], n: usize) { par for i in 0..n { p[i] = q[i] + 1i64 } }
fn main() -> i32 { region r { let a = alloc<i64>(4000001) in r
  let n = 4000000usize
  go(&mut a[0usize..n], &mut a[1usize..(n + 1usize)], n)
  let mut twos = 0i64
  for i in 0usize..n { if a[i] != 1i64 { twos = twos + 1i64 } }
  print_i64(twos) }
  0i32 }
