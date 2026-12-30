// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let p = &mut a[0usize..4usize]
  let mut q = id(p)
  q[0usize] = 5i64
  print_i64(a[0usize])
  q[0usize] = 6i64
  0i32
}
