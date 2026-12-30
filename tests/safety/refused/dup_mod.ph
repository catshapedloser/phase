// refused: E_DUPLICATE_NAME
mod m { pub fn h() -> i64 { 1 } }
mod m { pub fn h() -> i64 { 2 } }
pub fn main() -> i32 {
  print_i64(m::h())
  0i32
}
