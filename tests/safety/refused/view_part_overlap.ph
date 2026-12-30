// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  p[0usize] = a[3usize] + 1i64
  p[3usize] = 2i64
  print_i64(a[3usize])
  p[3usize] = 2i64
  0i32
}
