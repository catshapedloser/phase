// refused: E_REGION_ESCAPE

pub fn main() -> i32 {
  let mut r = &0i64; for i in 0..3 { r = &(i + 1i64) }; print_i64(*r)
  0i32
}
