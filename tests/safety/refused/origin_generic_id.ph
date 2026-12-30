// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  a.fill(1i64)
  let p = id(&mut a[0usize..4usize])
  let z = a[0usize]
  p[0usize] = 9i64 + z
  print_i64(a[0usize])
  p[0usize] = 11i64 }
  0i32
}
