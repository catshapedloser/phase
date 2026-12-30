// refused: E_TYPE_MISMATCH
fn cut(a: &[i32]) -> Option<&mut [i32]> { Some(&a[0usize..2usize]) }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  match cut(&a) { Some(p) => { p[1usize] = 2i32 }, None => { } }
  print_i64(a[1usize] as i64)
  0i32
}
