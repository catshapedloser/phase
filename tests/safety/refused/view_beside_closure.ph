// refused: E_HIDDEN_ALLOC
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  let f = |x| { p = a[4usize..8usize] }
  f(0i64)
  p[0usize] = a[4usize] + 9i64
  p[0usize] = a[4usize] + 9i64
  0i32
}
