// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(1000000usize) in r
  for i in 0usize..1000000usize { a[i] = i as i64 }
  let p = id(&mut a[0usize..1000000usize])
  par for i in 0usize..1000000usize { p[i] = a[999999usize - i] }
  let mut bad = 0i64
  for i in 0usize..1000000usize { if a[i] != (999999usize - i) as i64 { bad = bad + 1i64 } }
  print_i64(bad) }
  0i32
}
