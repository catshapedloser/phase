// refused: E_UNKNOWN_TYPE
mod m { pub struct B { s: i64 } pub fn mk() -> B { B { s: 3 } } pub mod k { pub fn g(b: &super::B) -> i64 { b.s } } }
pub fn main() -> i32 {
  let b = m::mk(); print_i64(m::k::g(&b))
  0i32
}
