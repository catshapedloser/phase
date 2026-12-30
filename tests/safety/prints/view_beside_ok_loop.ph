// prints: 8
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  let q = a[4usize..8usize]
  for i in 0usize..3usize { p[i] = q[i] + a[7usize] + p[i] }
  print_i64(p[0usize] + p[1usize] + 2i64)
  0i32
}
