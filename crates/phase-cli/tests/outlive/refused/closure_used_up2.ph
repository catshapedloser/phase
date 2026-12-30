struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn main() -> i32 { let k = Keep(mkt(65), 1); let s = k.t.as_flat(); let f = |x: i64| k.n + x; println("{f(1)}"); println("{s[1]}"); 0 }
