// refused: E_PRIVATE_ITEM
mod m { pub struct B { s: i64 } pub fn mk() -> B { B { s: 4 } } }
pub fn main() -> i32 {
  let b = m::B { s: 9 }; print_i64(1)
  0i32
}
