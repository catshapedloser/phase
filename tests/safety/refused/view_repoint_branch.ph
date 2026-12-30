// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  if b[0usize] == 5i64 { p = b[0usize..4usize] }
  p[0usize] = 7i64
  print_i64(a[0usize])
  p[0usize] = 8i64
  0i32
}
