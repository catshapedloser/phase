// prints: 2
struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
struct Outer { k: Keep, n: i64 }
struct Hold { k: &mut Keep }
struct Seen { t: tensor<u8>[64], s: &[u8] }
enum Opt { None, Some(tensor<u8>[64]) }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn main() -> i32 { let mut k = Keep(mkt(65), 1); let g = |i: i64| { |j: i64| { reset(&mut k); j + i } }; let hh = g(1); println("{hh(1)}"); 0 }
