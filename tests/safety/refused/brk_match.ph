// refused: E_LOOP_JUMP

pub fn main() -> i32 {
  let n = 1; match n { 1 => { break; }, _ => { print_i64(2) } }; print_i64(1)
  0i32
}
