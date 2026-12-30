// prints: 1 2 3 4 5 6 7 8
// fixed: 1c2bfd4 Option<T> in a generic function counted 8 bytes for T
pub copy struct Big { pub a: i64, pub b: i64, pub c: i64, pub d: i64 }
fn opt<copy T>(x: T, z: T) -> T { let y: Option<T> = Some(x)
  let w: Option<T> = Some(z)
  match y { Some(v) => v, None => match w { Some(u) => u, None => z } } }
fn grid<copy T>(x: T, z: T) -> T { let k: (T, i64) = (z, 1i64)
  let (m, _) = k
  let q: Result<T, i64> = Ok(m)
  match q { Ok(v) => v, Err(_) => x } }
pub fn main() -> i32 {
  let r = opt(Big(1, 2, 3, 4), Big(5, 6, 7, 8))
  println("{r.a} {r.b} {r.c} {r.d}")
  let s = grid(Big(1, 2, 3, 4), Big(5, 6, 7, 8))
  println("{s.a} {s.b} {s.c} {s.d}")
  0
}
