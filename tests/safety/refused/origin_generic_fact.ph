// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  let p = id(&mut a[0usize..8usize])
  for i in 0usize..8usize { a[i] = 3i32 }
  p[1usize] = 2000000000i32
  let mut t: i64 = 0i64
  for i in 0usize..8usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t)
  0i32
}
