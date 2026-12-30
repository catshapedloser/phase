// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  for i in 0usize..3usize { p[0usize] = a[0usize] + 1i64
    p = b[0usize..4usize] }
  print_i64(p[0usize])
  0i32
}
