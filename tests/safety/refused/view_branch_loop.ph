// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  for i in 0usize..2usize { if i == 0usize { p[0usize] = 9i64 } else { print_i64(a[0usize]) } }
  p[1usize] = 1i64
  0i32
}
