// refused: E_BORROW_ALIAS
fn run(s: &mut [i64], k: usize) -> i64 { let t = [&mut s[0usize..8usize], &mut s[k..(k+8usize)]]
  t[0usize][0] = 1i64
  t[1usize][0] = 5i64
  t[0usize][0] }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(run(a, 0usize)) }
  0i32 }
