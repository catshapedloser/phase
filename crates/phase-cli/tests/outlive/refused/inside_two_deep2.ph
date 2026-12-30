struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn first(b: &[u8]) -> u8 { b[0] }
struct Hold { c: &mut Card }
struct H2 { h: &Hold }
fn deep(x: &H2, b: &[u8]) { x.h.c.name = view(b) }
fn main() -> i32 { let mut c = Card("x", 1); if true { let b = mkt(65); let h = Hold(&mut c); let x = H2(&h); deep(&x, b.as_flat()) }; println("{c.name}"); 0 }
