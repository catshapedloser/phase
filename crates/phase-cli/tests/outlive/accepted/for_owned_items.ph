// prints: 66
struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn main() -> i32 { let ks = [Keep(mkt(65), 1), Keep(mkt(66), 2)]; let z = mkt(1); let mut s = z.as_flat(); for k in &ks { if k.n == 2 { s = k.t.as_flat() } }; println("{s[1]}"); 0 }
