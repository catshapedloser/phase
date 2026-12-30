// refused: E_IMMUT_ASSIGN
struct S { n: i64 }
pub fn main() -> i32 { let mut s = S(1i64)
  let f = |k| { s.n = k }
  f(4i64)
  print_i64(s.n)
  0i32 }
