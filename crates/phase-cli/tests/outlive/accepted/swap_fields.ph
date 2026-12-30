// prints: 66
struct Quad { x: tensor<u8>[64], y: tensor<u8>[64] }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn main() -> i32 { let mut q = Quad(mkt(65), mkt(66)); q = Quad(q.y, q.x); let v = q.x.as_flat(); q.y = mkt(1); println("{v[0]}"); 0 }
