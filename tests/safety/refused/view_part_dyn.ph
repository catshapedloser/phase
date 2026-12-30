// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let k = b[0usize] as usize
  let mut p = a[0usize..4usize]
  p[0usize] = a[k] + 1i64
  p[2usize] = a[k] + 1i64
  0i32
}
