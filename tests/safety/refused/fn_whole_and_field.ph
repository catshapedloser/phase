// refused: E_BORROW_ALIAS
struct W { a: i64, b: i64 }
fn f(w: &mut W, x: &mut i64) -> i64 { w.a = 1i64
  *x = 5i64
  w.a }
pub fn main() -> i32 { let mut w = W(0i64, 0i64)
  print_i64(f(&mut w, &mut w.a))
  0i32 }
