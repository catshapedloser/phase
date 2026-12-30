// refused: E_LOOP_JUMP

pub fn main() -> i32 {
  let mut i = 0i64; while i < 3 { let f = |x| { if x > 1i64 { break; }; x }; print_i64(f(i)); i = i + 1 }
  0i32
}
