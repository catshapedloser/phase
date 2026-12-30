// prints: 66
struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
struct Seen { t: tensor<u8>[64], s: &[u8] }
fn mks(v: u8) -> Seen { let t = mkt(v); let s = t.as_flat(); Seen(t, s) }
fn main() -> i32 { let mut c = mks(65); if true { let d = mks(66); c = d }; println("{c.s[1]}"); 0 }
