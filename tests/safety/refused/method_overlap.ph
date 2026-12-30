// refused: E_BORROW_ALIAS
struct W { s: &mut [i64] }
impl W { fn go(&mut self, q: &mut [i64]) -> i64 { self.s[0] = 1i64
  q[0] = 5i64
  self.s[0] } }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  let mut k = W(&mut a[0usize..8usize])
  print_i64(k.go(&mut a[0usize..8usize])) }
  0i32 }
