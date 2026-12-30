// refused: E_BORROW_ALIAS
struct H { n: i64 }
impl H { fn pick(&self, d: &mut [i64]) -> &mut [i64] { d } }
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [2i64; 8]
  let h = H(1i64)
  let mut q = h.pick(&mut a[0usize..4usize])
  q[0usize] = 5i64
  print_i64(a[0usize])
  q[0usize] = 6i64
  0i32
}
