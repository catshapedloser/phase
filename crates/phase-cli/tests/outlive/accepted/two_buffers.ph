// prints: 66
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
struct Two { a: tensor<u8>[64], b: tensor<u8>[64] }
fn main() -> i32 { let a = mkt(65); let b = mkt(66); let s = b.as_flat(); let mut p = Two(a, b); p.a = mkt(1); println("{s[1]}"); 0 }
