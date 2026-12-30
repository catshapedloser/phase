struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn first(b: &[u8]) -> u8 { b[0] }
struct Hold { k: &mut Keep }
struct H2 { h: &Hold }
fn deep(x: &H2) { reset(x.h.k) }
fn main() -> i32 { let mut k = Keep(mkt(65), 1); let s = k.t.as_flat(); let h = Hold(&mut k); let x = H2(&h); deep(&x); println("{s[1]}"); 0 }
