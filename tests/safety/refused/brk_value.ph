// refused: E_LOOP_JUMP

pub fn main() -> i32 {
  let mut i = 0; while i < 3 { break 5; }; print_i64(i)
  0i32
}
