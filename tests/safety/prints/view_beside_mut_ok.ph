// prints: 2
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let p = &mut a[0usize..4usize]
  p[0usize] = a[4usize] + 1i64
  print_i64(p[0usize])
  0i32
}
