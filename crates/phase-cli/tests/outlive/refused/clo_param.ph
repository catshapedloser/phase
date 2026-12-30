struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn main() -> i32 { let mut k = Keep(mkt(65), 1); let f = |q: &mut Keep| { let s = q.t.as_flat(); q.t = mkt(66); s[1] as i64 }; println("{f(&mut k)}"); 0 }
