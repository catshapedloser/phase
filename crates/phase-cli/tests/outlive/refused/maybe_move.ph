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
  let z = mkt(1)
  let n = z[0]
  let mut s = z.as_flat()
  let mut t = mkt(2)
  if true { let a = mkt(65); let b = mkt(66); s = a.as_flat(); t = if n > 1 { a } else { b } }
  println("{t[0]} {s[1]}")
  0
}
