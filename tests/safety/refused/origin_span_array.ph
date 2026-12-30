// refused: E_BORROW_ALIAS
fn go(v: [&mut [i64]; 2], q: &mut [i64]) -> i64 { let mut w = v
  w[0usize][0usize] = 1i64
  q[0usize] = 9i64
  w[0usize][0usize] }
fn run(a: &mut [i64], k: usize) -> i64 { go([&mut a[0usize..2usize], &mut a[2usize..4usize]], &mut a[k..(k + 4usize)]) }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  print_i64(run(a, 0usize)) }
  0i32
}
