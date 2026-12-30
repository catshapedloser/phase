// refused: E_TYPE_MISMATCH
pub fn main() -> i32 {
  let t = tensor<f64>[2, 2](1.0)
  let x = t[0, 0, 0]
  0i32
}
