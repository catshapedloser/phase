// refused: E_BORROW_ALIAS
struct S { v: Option<&mut [i64]> }
fn go(e: S, q: &mut [i64]) -> i64 { let S1 = e
  match S1.v { Some(p) => { p[0usize] = 1i64
  q[0usize] = 9i64
  p[0usize] }, None => 0i64 } }
fn run(a: &mut [i64], k: usize) -> i64 { go(S(Some(&mut a[0usize..2usize])), &mut a[k..(k + 2usize)]) }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  print_i64(run(a, 0usize)) }
  0i32
}
