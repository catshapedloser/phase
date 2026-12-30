// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  let b: &mut [i64] = alloc<i64>(8usize) in r
  let mut v = [&mut b[0usize..4usize], &mut b[4usize..8usize]]
  v[0usize] = &mut a[0usize..4usize]
  v[0usize][0usize] = 9i64
  print_i64(a[0usize])
  v[0usize][0usize] = 10i64 }
  0i32
}
