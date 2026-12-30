// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = &mut a[0usize..4usize]
  let f = |x| { if x == 0i64 { p[0usize] = 9i64 } else { print_i64(a[0usize]) } }
  f(0i64)
  f(1i64)
  0i32
}
