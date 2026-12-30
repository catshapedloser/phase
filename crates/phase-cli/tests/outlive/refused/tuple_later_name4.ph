struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
enum Own { No, Yes(tensor<u8>[64], &[u8]) }
fn mk() -> Own { let t = mkt(65); let s = t.as_flat(); Own::Yes(t, s) }
fn main() -> i32 { match mk() { Own::Yes(t, s) => { println("{eat(t)}"); println("{s[1]}") }, Own::No => println("no") }; 0 }
