// refused: E_DUPLICATE_NAME
struct P { x: i64 }
impl P { fn g(&self) -> i64 { 1 } }
impl P { fn g(&self) -> i64 { 2 } }
pub fn main() -> i32 {
  let p = P { x: 1 }; print_i64(p.g())
  0i32
}
