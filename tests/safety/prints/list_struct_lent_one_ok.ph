// prints: 25 56 1564 37
// One struct of a list, lent: every field is the struct's own, not the place in the list
struct In { k: i64 }
struct P { x: i64, y: i64 }
struct D { i: In, y: i64 }
fn times(a: &P, n: i64) -> i64 { a.y * n }
fn both(a: &mut P, b: &mut P) -> i64 { a.y = 5i64
  b.x = 6i64
  a.y * 10i64 + b.x }
pub fn main() -> i32 {
  let mut g = [P(1i64, 2i64), P(5i64, 4i64)]
  let v = &g[1usize]
  print_i64(times(v, 5i64) + v.x)
  print_i64(both(&mut g[0usize], &mut g[1usize]))
  print_i64(g[0usize].x * 1000i64 + g[0usize].y * 100i64 + g[1usize].x * 10i64 + g[1usize].y)
  let mut d = [D(In(1i64), 2i64), D(In(3i64), 4i64)]
  let e = d
  d[1usize].i.k = 7i64
  let w = &d[1usize].i
  print_i64(e[1usize].i.k * 10i64 + w.k)
  0i32
}
