// refused: E_PRIVATE_ITEM
mod inner { pub struct Boxed { secret: i64 } pub fn make() -> Boxed { Boxed { secret: 42 } } }
fn main() { let b = inner::make(); print_i64(b.secret); }
