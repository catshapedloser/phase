// refused: E_IMMUT_BORROW
fn f(s: &mut [u8]) {}
fn g(ro: &[u8]) { f(ro[0usize..2usize]) }
pub fn main() -> i32 { 0i32 }
