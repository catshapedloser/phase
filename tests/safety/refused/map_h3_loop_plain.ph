// refused: E_BORROW_ALIAS
pub fn main() -> i32 { let mut a = [1i64; 4]
  let b = [2i64; 4]
  let mut p = &b[0usize..4usize]
  for i in 0i64..3i64 { a[0] = i
    print_i64(p[0])
    p = &a[0usize..4usize] }
  0i32 }
