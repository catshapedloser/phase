// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  let q = a[4usize..8usize]
  let r = &mut p
  *r = a[4usize..8usize]
  p[0usize] = 9i64
  print_i64(q[0usize])
  p[0usize] = 9i64
  0i32
}
