// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = &mut a[0usize..4usize]
  let mut q = p
  p = &mut b[0usize..4usize]
  q[0usize] = 7i64
  print_i64(a[0usize])
  q[0usize] = 8i64
  p[0usize] = 1i64
  0i32
}
