// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 {
  let mut a = [1i64; 4]
  let p = id(&mut a[0usize..4usize])
  let z = a[0usize]
  p[0usize] = 9i64
  print_i64(z + a[0usize])
  p[0usize] = 1i64
  0i32
}
