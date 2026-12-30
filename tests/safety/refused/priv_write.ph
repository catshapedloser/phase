// refused: E_PRIVATE_ITEM
mod m { pub struct B { s: i64, pub t: i64 } pub fn mk() -> B { B { s: 4, t: 5 } } }
pub fn main() -> i32 {
  let mut b = m::mk(); b.s = 9; print_i64(b.t)
  0i32
}
