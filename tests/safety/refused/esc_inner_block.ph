// refused: E_REGION_ESCAPE

pub fn main() -> i32 {
  let r = { let x = 42; &x }; print_i64(*r)
  0i32
}
