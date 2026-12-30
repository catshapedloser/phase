// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let m = true; match m { 1 => print_i64(1), _ => print_i64(2) }
  0i32
}
