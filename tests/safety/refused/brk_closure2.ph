// refused: E_LOOP_JUMP

pub fn main() -> i32 {
  for i in 0..3 { let f = |x| { if x > 1i64 { continue; }; x }; print_i64(f(1)) }
  0i32
}
