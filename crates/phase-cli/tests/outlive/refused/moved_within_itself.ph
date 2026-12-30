struct Keep { t: tensor<u8>[64], n: i64 }
struct Seen { t: tensor<u8>[64], s: &[u8] }
struct Two { a: tensor<u8>[64], b: tensor<u8>[64] }
struct Quad { x: tensor<u8>[64], y: tensor<u8>[64], s: &[u8] }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn mks(v: u8) -> Seen { let t = mkt(v); let s = t.as_flat(); Seen(t, s) }
fn main() -> i32 { let a = mkt(65); let v = a.as_flat(); let mut p = Quad(a, mkt(66), v); p = Quad(p.y, p.x, p.s); p.y = mkt(67); println("{p.s[1]}"); 0 }
