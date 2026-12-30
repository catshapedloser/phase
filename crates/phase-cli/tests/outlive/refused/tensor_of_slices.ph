struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn first(b: &[u8]) -> u8 { b[0] }
fn main() -> i32 { let mut t = mkt(65); let x = tensor<&[u8]>[2](&t); t = mkt(66); println("{x[0][1]}"); 0 }
