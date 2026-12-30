// refused: E_TYPE_MISMATCH
enum Kind { A, B }
pub fn main() -> i32 { let k = Kind::B; let v = match k { Kind::A => 10, Kind::B => 2.5 }; print_i64(v); 0i32 }
