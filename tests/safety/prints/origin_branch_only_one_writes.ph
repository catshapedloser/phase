// prints: 1
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut p = a[0usize..4usize]
  if a[7usize] == 5i64 { p[0usize] = 9i64 } else { print_i64(a[0usize]) }
  0i32
}
