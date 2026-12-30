// refused: E_BORROW_ALIAS
struct H { d: &mut [i64], n: i64 }
pub fn main() -> i32 {
  let mut a = [1i64; 8]
  let mut b = [1i64; 8]
  let mut hs = [H(&mut b[0usize..2usize], 0i64), H(&mut b[4usize..6usize], 0i64)]
  hs[0usize].d = &mut a[0usize..2usize]
  hs[0usize].d[0usize] = 7i64
  print_i64(a[0usize])
  hs[0usize].d[0usize] = 8i64
  0i32
}
