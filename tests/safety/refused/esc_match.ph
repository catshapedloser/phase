// refused: E_REGION_ESCAPE

pub fn main() -> i32 {
  let r = match 3i64 { 3 => { let y = 4i64; &y }, _ => &0i64 }; print_i64(*r)
  0i32
}
