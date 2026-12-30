// refused: E_BORROW_ALIAS
fn go(v: [&mut [i64]; 2], q: &mut [i64]) -> () { let mut w = v
  par for i in 0usize..1000000usize { q[i] = w[0usize][999999usize - i] } }
fn run(a: &mut [i64], k: usize) -> () { go([&mut a[0usize..1000000usize], &mut a[1000000usize..1000001usize]], &mut a[k..(k + 1000000usize)]) }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(2000001usize) in r
  for i in 0usize..1000000usize { a[i] = i as i64 }
  run(a, 0usize)
  let mut bad = 0i64
  for i in 0usize..1000000usize { if a[i] != (999999usize - i) as i64 { bad = bad + 1i64 } }
  print_i64(bad) }
  0i32
}
