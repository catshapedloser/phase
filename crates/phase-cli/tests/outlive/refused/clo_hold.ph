struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
struct Hold { k: &mut Keep }
fn main() -> i32 { let mut k = Keep(mkt(65), 1); let f = |h: Hold| { h.k.t = mkt(66); 1 }; let s = k.t.as_flat(); println("{f(Hold(&mut k))}"); println("{s[1]}"); 0 }
