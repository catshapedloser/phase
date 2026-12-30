// prints: 1 127 3812 78 9774
// A list of structs is copied whole, each struct too, so nothing written to one shows in the other
struct P { x: i64, y: i64 }
fn made(n: i64) -> [P; 2] { [P(n, 2i64), P(3i64, n)] }
fn best(l: &[P]) -> P { let mut b = l[0usize]
  for i in 1..l.len { if l[i].x > b.x { b = l[i] } }
  b }
pub fn main() -> i32 {
  let mut g = [P(1i64, 2i64), P(3i64, 4i64)]
  let h = g
  g[0usize].x = 50i64
  print_i64(h[0usize].x)
  let mut a = P(1i64, 2i64)
  let mut twice = [a, a]
  a.x = 9i64
  twice[1usize].y = 7i64
  print_i64(twice[0usize].x * 100i64 + twice[0usize].y * 10i64 + twice[1usize].y)
  let mut s = h
  let t = s[0usize]
  s[0usize] = s[1usize]
  s[1usize] = t
  s[0usize].y = 8i64
  print_i64(s[0usize].x * 1000i64 + s[0usize].y * 100i64 + s[1usize].x * 10i64 + s[1usize].y)
  let mut m = made(6i64)
  let k = made(8i64)
  m[0usize].x += 1i64
  print_i64(m[0usize].x * 10i64 + k[1usize].y)
  let mut l = [P(1i64, 2i64), P(9i64, 4i64), P(3i64, 1i64)]
  let mut b = best(&l)
  b.y = 77i64
  l[1usize].x = 0i64
  print_i64(b.x * 1000i64 + b.y * 10i64 + l[1usize].y)
  0i32
}
