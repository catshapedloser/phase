// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let m = 1i64; match m { true => print_i64(1), _ => print_i64(2) }
  0i32
}
