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
  let mut s = "x"
  if true { let b = mkt(65); set(&mut s, b.as_flat()) }
  println("{s}")
  0
}
fn set(s: &mut str, b: &[u8]) { *s = view(b) }
