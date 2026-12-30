// refused: E_IMMUT_ASSIGN
struct S { n: i64 }
const A: [i64; 2] = [1i64, 2i64];
pub fn main() -> i32 { for i in 0usize..2usize { A[i] += 1i64 }
  0i32 }
