// refused: E_BORROW_ALIAS
fn go(p: Option<&mut [i64]>, q: &mut [i64]) -> i64 { match p { Some(z) => { z[0] = 1i64
  q[0] = 5i64
  z[0] }, None => 0i64, } }
fn run(a: &mut [i64], k: usize) -> i64 { go(Some(&mut a[0usize..8usize]), &mut a[k..(k+8usize)]) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(run(a, 0usize)) }
  0i32 }
