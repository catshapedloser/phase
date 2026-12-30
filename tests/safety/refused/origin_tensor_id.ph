// refused: E_BORROW_ALIAS
fn id<T>(x: T) -> T { x }
pub fn main() -> i32 { let mut t = tensor<i64>[1000](5i64)
  let k = id(t.as_flat())
  t = tensor<i64>[1000](7i64)
  let u = tensor<i64>[1000](8i64)
  print_i64(k[0usize] + u[0usize])
  0i32
}
