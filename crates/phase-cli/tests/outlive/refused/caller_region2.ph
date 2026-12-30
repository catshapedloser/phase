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
  region r {
    let mut b = mkt(65)
    let c = mk(b.as_flat()) in r
    b = mkt(66)
    println("{c[0].name}")
  }
  0
}
fn mk(b: &[u8]) in r -> &mut [Card] { let a = alloc<Card>(2) in r; a[0] = Card(view(b), 1); a[1] = Card("x", 2); a }
