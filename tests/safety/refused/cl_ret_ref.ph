// refused: E_REGION_ESCAPE

pub fn main() -> i32 {
  let g = |k| { let y = k + 1i64; &y }; print_i64(*g(3))
  0i32
}
