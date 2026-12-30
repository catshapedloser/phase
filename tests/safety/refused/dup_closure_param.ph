// refused: E_DUPLICATE_NAME

pub fn main() -> i32 {
  let f = |a, a| a + 1i64; print_i64(f(1, 2))
  0i32
}
