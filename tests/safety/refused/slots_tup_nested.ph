// refused: E_BORROW_ALIAS
fn keep<T>(v: T) -> T { v }
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let (p, q) = keep((&mut a[0usize..2usize], 1i64))
  p[0usize] = 5i64
  print_i64(a[0usize])
  p[0usize] = 6i64
  0i32
}
