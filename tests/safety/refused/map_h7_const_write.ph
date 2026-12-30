// refused: E_IMMUT_ASSIGN
const A: [i64; 4] = [1i64, 2i64, 3i64, 4i64];
pub fn main() -> i32 { A[0] = 5i64
  print_i64(A[0])
  0i32 }
