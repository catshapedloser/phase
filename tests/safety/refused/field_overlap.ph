// refused: E_BORROW_ALIAS
struct S { x: i64 }
fn go(p: &mut i64, q: &mut S) -> i64 { *p = 1i64
  q.x = 5i64
  *p }
fn main() -> i32 { let mut s = S(0i64)
  print_i64(go(&mut s.x, &mut s))
  0i32 }
