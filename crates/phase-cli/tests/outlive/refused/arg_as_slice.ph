fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn first(s: &[u8], n: i64) -> i64 { s[1] as i64 + n }
fn main() -> i32 { let mut b = mkt(65); println("{first(b, { b = mkt(66); 1 })}"); 0 }
