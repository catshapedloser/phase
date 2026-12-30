// refused: E_BORROW_ALIAS

pub fn main() -> i32 {
  let mut t = tensor<i64>[4](1i64)
  let k = t.as_flat_mut()
  let z = t[0usize]
  k[0usize] = 7i64 + z
  print_i64(k[0usize])
  0i32
}
