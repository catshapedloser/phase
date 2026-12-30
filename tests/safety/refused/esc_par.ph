// refused: E_PAR_EXIT

pub fn main() -> i32 {
  par for i in 0..4 { break }; print_i64(1)
  0i32
}
