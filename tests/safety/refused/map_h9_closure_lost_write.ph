// refused: E_IMMUT_ASSIGN
pub fn main() -> i32 { let mut n = 0i64
  let add = |k| { n = n + k }
  add(1i64)
  add(2i64)
  print_i64(n)
  0i32 }
