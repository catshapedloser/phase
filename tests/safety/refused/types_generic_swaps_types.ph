// refused: E_TYPE_MISMATCH
fn pick<A, B>(a: A, b: B) -> A { b }
pub fn main() -> i32 { print_i64(pick(5i64, 2i32))
  0i32 }
