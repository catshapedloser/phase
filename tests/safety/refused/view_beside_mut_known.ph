// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = &mut a[0usize..4usize]
  for i in 0usize..2usize { p[0usize] = a[4usize] + 1i64
    p = &mut a[4usize..8usize] }
  0i32
}
