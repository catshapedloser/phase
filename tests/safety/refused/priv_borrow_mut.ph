// refused: E_PRIVATE_ITEM
mod m { pub struct B { s: i64 } pub fn mk() -> B { B { s: 4 } } }
pub fn main() -> i32 {
  let mut b = m::mk(); let r = &mut b.s; *r = 1; print_i64(*r)
  0i32
}
