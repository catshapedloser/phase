// refused: E_BORROW_ALIAS
struct S { x: [i64; 4], y: [i64; 4] }
pub fn main() -> i32 {
  let mut s = S([1i64; 4], [2i64; 4])
  let mut p = s.x[0usize..2usize]
  p[0usize] = s.x[1usize] + 1i64
  p[1usize] = s.x[0usize] + 1i64
  0i32
}
