// refused: E_BORROW_ALIAS
struct W { a: i64, b: i64 }
impl W { fn f(&mut self, x: &mut i64) -> i64 { self.a = 1i64
    *x = 5i64
    self.a } }
pub fn main() -> i32 { let mut w = W(0i64, 0i64)
  print_i64(w.f(&mut w.a))
  0i32 }
