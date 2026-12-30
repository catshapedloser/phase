// prints: 5
struct P { x: i64 }
fn f(p: &P) -> &i64 { &p.x }
pub fn main() -> i32 {
  let p = P { x: 5 }; print_i64(*f(&p))
  0i32
}
