// prints: 65 66 67
pub fn main() -> i32 {
  let s = "ABC"
  let b: u8 = s[0]
  print_i64(b as i64)
  for i in 1usize..s.len { print_i64(s[i] as i64) }
  0i32
}
