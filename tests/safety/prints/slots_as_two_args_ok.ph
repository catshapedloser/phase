// prints: 1
struct P { x: i64, y: i64 }
fn go(a: &mut P, b: &mut P) -> i64 { a.x = 1i64
  b.x = 2i64
  a.x }
pub fn main() -> i32 {
  let mut g = [P(1i64, 2i64), P(3i64, 4i64)]
  print_i64(go(&mut g[0usize], &mut g[1usize]))
  0i32
}
