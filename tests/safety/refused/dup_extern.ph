// refused: E_DUPLICATE_NAME
extern "C" { fn hh(a: i64) -> i64; fn hh(a: f64) -> i64; }
pub fn main() -> i32 {
  print_i64(1)
  0i32
}
