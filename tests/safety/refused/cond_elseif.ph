// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let x = 3i64; if false { print_i64(1) } else if x { print_i64(2) }
  0i32
}
