// refused: E_IMMUT_BORROW
const A: [i64; 4] = [1i64, 2i64, 3i64, 4i64];
fn w(p: &mut [i64]) { p[0] = 5i64 }
pub fn main() -> i32 { w(&mut A[0usize..4usize])
  print_i64(A[0])
  0i32 }
