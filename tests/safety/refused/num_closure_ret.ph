// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let t = true; let f = |x| if t { 1 } else { 2.5 }; print_i64(f(1))
  0i32
}
