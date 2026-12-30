struct Card { name: str, n: i64 }
struct Deck { top: Card, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
struct Hold { k: &mut Keep }
struct Seen { t: tensor<u8>[64], s: &[u8] }
enum Maybe { None, Some(str) }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn id<T>(x: T) -> T { x }
fn eat(t: tensor<u8>[64]) -> i64 { t[0] as i64 }
fn eatk(k: Keep) -> i64 { k.n }
fn same(t: tensor<u8>[64]) -> tensor<u8>[64] { t }
fn renew(t: &mut tensor<u8>[64]) { *t = mkt(66) }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn reset2(k: &mut Keep) { reset(k) }
fn reset_if(k: &mut Keep, n: i64) -> i64 { if n > 0 { reset2(k) }; n }
fn by_hold(h: &Hold) { reset(h.k) }
fn by_held(h: Hold) { let k = h.k; reset(k) }
fn trade(a: &mut Keep, b: &mut Keep) { a.t = mkt(1); b.t = mkt(2) }
fn more(b: &mut StrBuf) { for i in 0..99 { sb_push_str(b, "xxxxxxxx") } }
fn add(a: i64, b: i64) -> i64 { a + b }
fn put(c: &mut Card, b: &[u8]) { c.name = view(b) }
fn puts(s: &mut str, b: &[u8]) { *s = view(b) }
fn puts2(s: &mut str, b: &[u8]) { puts(s, b) }
fn show(c: &Card) { println("{c.name}") }
fn show2(d: &Deck) { show(&d.top) }
fn shows(s: &str) { println("{*s}") }
fn sum(b: &[u8]) -> i64 { let mut n = 0; for c in b { n += c as i64 }; n }
fn hold(b: &[u8]) in r -> &mut [Card] { let a = alloc<Card>(1) in r; a[0] = Card(view(b), 1); a }
fn main() -> i32 {
  region r {
    let mut c = alloc<Card>(1) in r
    c[0] = Card("x", 1)
    if true { let b = mkt(65); c = hold(b.as_flat()) in r }
    println("{c[0].name}")
  }
  0
}
