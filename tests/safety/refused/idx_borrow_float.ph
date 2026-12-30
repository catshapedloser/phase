// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let mut xs = [10, 20, 30]; let r = &mut xs[1.0]; *r = 4; print_i64(xs[1])
  0i32
}
