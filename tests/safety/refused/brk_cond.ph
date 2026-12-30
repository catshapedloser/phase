// refused: E_LOOP_JUMP

pub fn main() -> i32 {
  while { break; true } { print_i64(1) }; print_i64(2)
  0i32
}
