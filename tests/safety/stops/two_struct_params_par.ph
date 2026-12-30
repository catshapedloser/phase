// stops: aliasing mutable borrows: arguments overlap
struct Im { a: &mut [i64] }
fn go(m: Im, q: Im, n: usize) { par for i in 0..n { m.a[i] = q.a[n - 1usize - i] + 1i64 } }
fn run(a: &mut [i64], k: usize) { go(Im(&mut a[0usize..100000usize]), Im(&mut a[k..(k+100000usize)]), 100000usize) }
fn main() -> i32 { region r { let a = alloc<i64>(100000) in r
  run(a, 0usize)
  let mut bad = 0i64
  for i in 0usize..100000usize { if a[i] != 1i64 { bad = bad + 1i64 } }
  print_i64(bad) }
  0i32 }
