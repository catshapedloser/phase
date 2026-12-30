// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let mut i = 0i64; while i < 3 { invariant i; i = i + 1 }; print_i64(i)
  0i32
}
