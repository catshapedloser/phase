// refused: E_BORROW_ALIAS
enum E { Two(&mut [i64], &mut [i64]), No }
fn go(e: E) -> i64 { match e { E::Two(p, q) => { p[0usize] = 1i64
  q[0usize] = 9i64
  p[0usize] }, E::No => 0i64 } }
fn run(a: &mut [i64], k: usize) -> i64 { go(E::Two(&mut a[0usize..2usize], &mut a[k..(k + 2usize)])) }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  print_i64(run(a, 0usize)) }
  0i32
}
