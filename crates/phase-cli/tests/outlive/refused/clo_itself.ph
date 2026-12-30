fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
struct Seen { t: tensor<u8>[64], s: &[u8] }
fn main() -> i32 { let f = |v: u8| { let b = mkt(v); let s = b.as_flat(); Seen(b, s) }; let mut k = f(65); let s = k.s; k = f(66); println("{s[1]}"); 0 }
