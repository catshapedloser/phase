// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let mut xs = [10, 20, 30]; xs[1.5] = 5; print_i64(xs[1])
  0i32
}
