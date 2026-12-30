// prints: 5
struct P { x: i64 }
fn f(p: &P) -> &P { p }
pub fn main() -> i32 {
  let p = P { x: 5 }; print_i64(f(&p).x)
  0i32
}
