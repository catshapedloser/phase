struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
struct Seen { t: tensor<u8>[64], s: &[u8] }
enum See { No, Part(&[u8]) }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn mks(v: u8) -> Seen { let t = mkt(v); let s = t.as_flat(); Seen(t, s) }
fn pair() -> (tensor<u8>[64], &[u8]) { let t = mkt(65); let s = t.as_flat(); (t, s) }
fn main() -> i32 { let (d, s) = pair(); println("{eat(d)}"); println("{s[1]}"); 0 }
