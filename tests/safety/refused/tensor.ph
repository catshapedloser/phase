// refused: E_BORROW_ALIAS
fn go(p: &mut [i64], q: &mut [i64]) -> i64 { p[0] = 1i64
    q[0] = 5i64
    p[0] }
fn main() -> i32 { let mut t = tensor<i64>[16](0i64)
  let v = t.as_flat_mut()
  let x = &mut v[0usize..8usize]
  let y = &mut v[0usize..8usize]
  print_i64(go(x, y))
  0i32 }
