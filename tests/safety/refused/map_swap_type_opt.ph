// refused: E_TYPE_MISMATCH
fn f<T, U>(x: &Option<T>, y: &Option<U>) -> &Option<U> { x }
pub fn main() -> i32 { 0i32 }
