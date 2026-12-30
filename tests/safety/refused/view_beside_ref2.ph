// refused: E_BORROW_ALIAS
fn turn(x: &mut &mut [i64], y: &mut [i64]) -> () { *x = y }
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = &mut a[0usize..4usize]
  turn(&mut p, &mut a[4usize..8usize])
  p[0usize] = a[4usize] + 9i64
  p[0usize] = a[4usize] + 9i64
  0i32
}
