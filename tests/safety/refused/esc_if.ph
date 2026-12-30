// refused: E_REGION_ESCAPE

pub fn main() -> i32 {
  let r = if true { let x = 5i64; &x } else { let y = 6i64; &y }; print_i64(*r)
  0i32
}
