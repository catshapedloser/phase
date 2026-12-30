struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
struct Seen { t: tensor<u8>[64], s: &[u8] }
enum See { No, Part(&[u8]) }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn mks(v: u8) -> Seen { let t = mkt(v); let s = t.as_flat(); Seen(t, s) }
struct Node { t: &tensor<u8>[64], up: &Card }
struct Cur { t: &[u8] }
struct A { c: &Cur }
struct B { a: &A }
fn deep(x: &B) -> &[u8] { x.a.c.t }
fn main() -> i32 { let mut t = mkt(65); let c = Cur(t.as_flat()); let a = A(&c); let b = B(&a); let s = deep(&b); println("{eat(t)}"); println("{s[1]}"); 0 }
