// refused: E_PRIVATE_ITEM
mod m { pub struct B { s: i64 } pub fn mk() -> B { B { s: 4 } } }
fn g(b: &m::B) -> i64 { b.s }
pub fn main() -> i32 {
  let b = m::mk(); print_i64(g(&b))
  0i32
}
