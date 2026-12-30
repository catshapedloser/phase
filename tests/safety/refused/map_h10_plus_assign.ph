// refused: E_BORROW_ALIAS
pub fn main() -> i32 { let mut a = 4i64
  let p = &a
  a += 5i64
  print_i64(*p)
  0i32 }
