// refused: E_IMMUT_BORROW
fn set(p: &mut u8) -> () { *p = 70u8 }
pub fn main() -> i32 {
  let mut s = "ABC"
  set(&mut s[0usize])
  print_i64(s[0usize] as i64)
  0i32
}
