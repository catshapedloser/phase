// refused: E_IMMUT_ASSIGN
pub fn main() -> i32 {
  let mut s = "ABC"
  s[0usize] = 70u8
  print_i64(s[0usize] as i64)
  0i32
}
