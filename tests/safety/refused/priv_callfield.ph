// refused: E_PRIVATE_ITEM
mod m { pub struct B { f: fn(i64) -> i64 } fn h(x: i64) -> i64 { x } pub fn mk() -> B { B { f: h } } }
pub fn main() -> i32 {
  let b = m::mk(); print_i64(b.f(3))
  0i32
}
