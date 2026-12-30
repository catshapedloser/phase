struct Keep { t: tensor<u8>[64], n: i64 }
struct Seen { t: tensor<u8>[64], s: &[u8] }
struct Two { a: tensor<u8>[64], b: tensor<u8>[64] }
struct Quad { x: tensor<u8>[64], y: tensor<u8>[64], s: &[u8] }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn mks(v: u8) -> Seen { let t = mkt(v); let s = t.as_flat(); Seen(t, s) }
fn f() -> Quad { let p = Two(mkt(65), mkt(66)); let s = p.a.as_flat(); Quad(p.b, p.a, s) }
fn main() -> i32 { let mut q = f(); q.y = mkt(67); println("{q.s[1]}"); 0 }
