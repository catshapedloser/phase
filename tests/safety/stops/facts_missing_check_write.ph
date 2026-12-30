// stops: index out of bounds
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  for i in 0usize..9usize {
    for j in 2usize..0usize { a[i] = 1i64 }
    a[i] = 3i64
  }
  print_i64(a[1])
  0i32
}
