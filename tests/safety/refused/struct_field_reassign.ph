// refused: E_BORROW_ALIAS
struct Two { a: &mut [i64], b: &mut [i64] }
fn run(s: &mut [i64], k: usize, n: usize) -> i64 { let mut t = Two(&mut s[0usize..n], &mut s[n..(n+n)])
  t.b = &mut s[k..(k+n)]
  par for i in 0..n { t.a[i] = t.b[n - 1usize - i] + 1i64 }
  let mut bad = 0i64
  for i in 0usize..n { if s[i] != 1i64 { bad = bad + 1i64 } }
  bad }
fn main() -> i32 { region r { let a = alloc<i64>(200000) in r
  print_i64(run(a, 0usize, 100000usize)) }
  0i32 }
