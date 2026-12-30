// refused: E_BORROW_ALIAS
struct H { d: &mut [i64], n: i32 }
pub fn main() -> i32 {
  let mut a = [1i64; 4]
  let mut b = [2i64; 4]
  let mut h = H(&mut b[0usize..4usize], 1i32)
  h.d = &mut a[0usize..4usize]
  print_i64(a[0usize])
  h.d[0usize] = 9i64
  0i32
}
