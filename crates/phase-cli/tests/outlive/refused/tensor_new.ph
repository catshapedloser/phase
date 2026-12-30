struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn main() -> i32 { let k = Keep(mkt(65), 1); let s = k.t.as_flat(); let mut ts = tensor<Keep>[1](k); ts[0] = Keep(mkt(66), 2); println("{s[1]}"); 0 }
