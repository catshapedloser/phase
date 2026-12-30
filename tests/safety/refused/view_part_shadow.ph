// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  let mut q = a[4usize..8usize]
  if b[0usize] == 2i64 { let mut p = a[4usize..8usize]
    p[0usize] = q[0usize] + 1i64
    q[0usize] = p[0usize] }
  0i32
}
