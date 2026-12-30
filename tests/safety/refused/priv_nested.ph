// refused: E_PRIVATE_ITEM
mod m { pub struct A { s: i64 } pub struct B { pub a: A } pub fn mk() -> B { B { a: A { s: 4 } } } }
pub fn main() -> i32 {
  let b = m::mk(); print_i64(b.a.s)
  0i32
}
