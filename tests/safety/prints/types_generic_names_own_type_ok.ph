// prints: 5 7 8 10 9
fn same<T: Copy>(x: T) -> T { let y: T = x
  y }
fn opt<copy T>(x: T, z: T) -> T { let y: Option<T> = Some(x)
  match y { Some(v) => v, None => z } }
fn pair<copy T>(x: T) -> T { let mut y: T = x
  y = x
  let (a, b): (T, T) = (x, y)
  b }
fn swap<A, B>(a: A, b: B) -> (B, A) { let p: B = b
  let q: A = a
  (p, q) }
pub fn main() -> i32 { print_i64(same(5i64))
  print_i64(opt(7i64, 1i64))
  print_i64(pair(8i64))
  let (s, t) = swap(9i64, 10i64)
  print_i64(s)
  print_i64(t)
  0i32 }
