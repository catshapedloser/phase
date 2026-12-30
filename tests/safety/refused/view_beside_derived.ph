// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  let mut q = p[0usize..2usize]
  p = b[0usize..4usize]
  q[0usize] = 5i64
  print_i64(a[0usize])
  q[0usize] = 6i64
  print_i64(p[0usize])
  0i32
}
