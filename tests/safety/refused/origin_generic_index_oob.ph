// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  let b: &mut [i64] = alloc<i64>(8usize) in r
  let mut i = 0usize
  let q = id(&mut i)
  while i < 8usize { *q = 16usize
    a[i] = 77i64
    i = i + 1usize }
  let mut t = 0i64
  for j in 0usize..8usize { t = t + b[j] }
  print_i64(t) }
  0i32
}
