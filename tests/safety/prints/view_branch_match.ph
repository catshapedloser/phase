// prints: 9
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let mut p = a[0usize..4usize]
  match b[0usize] { 2 => { p[0usize] = 9i64
    print_i64(p[0usize]) }, _ => print_i64(a[0usize]) }
  0i32
}
