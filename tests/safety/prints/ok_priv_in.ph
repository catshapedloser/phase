// prints: 3
mod m { pub struct B { s: i64 } impl B { pub fn new() -> B { B { s: 3 } } pub fn get(&self) -> i64 { self.s } } }
pub fn main() -> i32 {
  let b = m::B::new(); print_i64(b.get())
  0i32
}
