// stops: index out of bounds
pub fn main() -> i32 {
  let s = "ABC"
  let mut k = 0usize
  for i in 0usize..3usize { k = k + 1usize }
  print_i64(s[k] as i64)
  0i32
}
