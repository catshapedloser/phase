// prints: 5 6
pub fn main() -> i32 {
  let mut g = [[1i64, 1i64, 1i64], [1i64, 1i64, 1i64], [1i64, 1i64, 1i64]]
  g[0usize][1usize] = 5i64
  g[2usize][1usize] = 6i64
  print_i64(g[0usize][1usize])
  print_i64(g[2usize][1usize])
  0i32
}
