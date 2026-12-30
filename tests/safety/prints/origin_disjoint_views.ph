// prints: 3
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut p = a[0usize..4usize]
  let q = a[4usize..8usize]
  p[0usize] = q[0usize] + 1i64
  print_i64(p[0usize] + q[0usize])
  0i32
}
