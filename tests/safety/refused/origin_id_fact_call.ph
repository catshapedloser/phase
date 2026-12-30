// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
fn clear(p: &mut [i32]) -> () { p.fill(3i32) }
pub fn main() -> i32 {
  region r { let a: &mut [i32] = alloc<i32>(8usize) in r
  let p = id(&mut a[0usize..8usize])
  clear(a)
  p[1usize] = 2000000000i32
  let mut t: i64 = 0i64
  for i in 0usize..8usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t) }
  0i32
}
