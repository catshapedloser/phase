// refused: E_TYPE_MISMATCH
struct H { x: &mut [i32], n: i64 }
fn f(h: &mut H) { h[0] = 3i32 }
pub fn main() -> i32 { 0i32 }
