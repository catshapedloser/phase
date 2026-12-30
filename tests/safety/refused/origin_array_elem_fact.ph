// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  region r { let b: &mut [i32] = alloc<i32>(8usize) in r
  let mut a: [i32; 8] = [1i32; 8]
  let mut v = [&mut b[0usize..4usize], &mut b[4usize..8usize]]
  v[0usize] = &mut a[0usize..8usize]
  for i in 0usize..8usize { a[i] = 3i32 }
  v[0usize][1usize] = 2000000000i32
  let mut t: i64 = 0i64
  for i in 0usize..8usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t) }
  0i32
}
