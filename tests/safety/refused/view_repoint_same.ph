// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  p = a[2usize..6usize]
  p[0usize] = 7i64
  print_i64(a[2usize])
  p[0usize] = 8i64
  0i32
}
