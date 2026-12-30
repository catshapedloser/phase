// refused: E_BORROW_ALIAS
struct H { d: &mut [i64], n: i32 }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  let b: &mut [i64] = alloc<i64>(8usize) in r
  let mut h = H(b, 1i32)
  h.d = &mut a[0usize..4usize]
  print_i64(a[0usize])
  h.d[0usize] = 9i64
  print_i64(a[0usize])
  h.d[0usize] = 10i64 }
  0i32
}
