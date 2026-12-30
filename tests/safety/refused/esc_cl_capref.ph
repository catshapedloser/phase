// refused: E_REGION_ESCAPE

pub fn main() -> i32 {
  let y = 7i64; let g = |k| { &y }; print_i64(*g(3i64))
  0i32
}
