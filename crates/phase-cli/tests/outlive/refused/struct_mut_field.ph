fn view(b: &[u8]) -> str { bytes_to_str(b, b.len) }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
struct Two { a: tensor<u8>[64], b: tensor<u8>[64] }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn grow(b: &mut StrBuf) -> i64 { for i in 0..99 { sb_push_str(b, "xxxxxxxx") }; 1 }
fn more(b: &mut StrBuf) { for i in 0..99 { sb_push_str(b, "xxxxxxxx") } }
fn reset(k: &mut Keep) { k.t = tensor<u8>[64](9) }
fn first(s: &[u8], n: i64) -> i64 { s[1] as i64 + n }

fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "hello")
  let s = b.data.as_flat()
  let w = Wr(&mut b)
  poke(&w)
  println("{s[1]}")
  0
}
struct Wr { b: &mut StrBuf }
fn poke(w: &Wr) { more(w.b) }
