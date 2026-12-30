// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[4usize..8usize]
  let mut q = p[0usize..2usize]
  q[0usize] = a[4usize] + 1i64
  q[0usize] = a[4usize] + 1i64
  0i32
}
