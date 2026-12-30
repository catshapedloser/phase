// refused: E_BORROW_ALIAS
fn run(a: &mut [i64], k: usize, n: usize) -> i64 { let p = &mut a[0usize..n]
  let q = &a[k..(k+n)]
  par for i in 0..n { p[i] = q[n - 1usize - i] + 1i64 }
  let mut bad = 0i64
  for i in 0usize..n { if p[i] != 1i64 { bad = bad + 1i64 } }
  bad }
fn main() -> i32 { region r { let a = alloc<i64>(100000) in r
  print_i64(run(a, 0usize, 100000usize)) }
  0i32 }
