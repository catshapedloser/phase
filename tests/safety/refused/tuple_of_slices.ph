// refused: E_BORROW_ALIAS
fn go(t: (&mut [i64], &mut [i64])) -> i64 { let (p, q) = t
  p[0] = 1i64
  q[0] = 5i64
  p[0] }
fn run(s: &mut [i64], k: usize) -> i64 { go((&mut s[0usize..8usize], &mut s[k..(k+8usize)])) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(run(a, 0usize)) }
  0i32 }
