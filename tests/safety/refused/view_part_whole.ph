// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  p[0usize] = 3i64
  let c = a
  p[0usize] = 4i64
  print_i64(c[0usize])
  0i32
}
