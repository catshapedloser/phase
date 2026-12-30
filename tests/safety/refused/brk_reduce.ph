// refused: E_PAR_EXIT

pub fn main() -> i32 {
  let s = par reduce(+, 0) for i in 0..4 { if i == 2 { break; }; 1 }; print_i64(s)
  0i32
}
