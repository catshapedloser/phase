// refused: E_REGION_ESCAPE
fn f() -> &[i64] {
  let g = [[1i64, 1i64, 1i64], [1i64, 1i64, 1i64], [1i64, 1i64, 1i64]]
  &g[1usize][0usize..2usize]
}
pub fn main() -> i32 {
  print_i64(f()[0usize])
  0i32
}
