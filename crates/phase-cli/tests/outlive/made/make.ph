// Writes many small programs that take a view of some memory, free the memory, and use the
// view: every way to hold a view, times every way to free what it looks at. For each one it
// also writes safe twins, which use the view first or take it again after.
// Each program starts with a line `//// refused <name>` or `//// accepted <name>`.

fn start(kind: str, name: str, o: usize, k: usize, h: usize) {
  println("//// {kind} {name}_{o}_{k}_{h}")
  println("{START}")
  println("fn main() -> i32 {{")
  println("  let n = mkt(3)[0] as i64")
}
fn stop() {
  println("  0")
  println("}}")
}

const START: str = "struct Card { name: str, n: i64 }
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
fn more(b: &mut StrBuf) { for i in 0..99 { sb_push_str(b, \"xxxxxxxx\") } }
fn add(a: i64, b: i64) -> i64 { a + b }
fn put(c: &mut Card, b: &[u8]) { c.name = view(b) }
fn puts(s: &mut str, b: &[u8]) { *s = view(b) }
fn puts2(s: &mut str, b: &[u8]) { puts(s, b) }
fn show(c: &Card) { println(\"{c.name}\") }
fn show2(d: &Deck) { show(&d.top) }
fn shows(s: &str) { println(\"{*s}\") }
fn sum(b: &[u8]) -> i64 { let mut n = 0; for c in b { n += c as i64 }; n }"

fn main() -> i32 {
  // How a view is held: text before the owner, text after it, and a use.
  let before = [
    "  let v = ",
    "  let v = view(",
    "  let v = ",
    "  let v = &",
    "  let v = Card(view(",
    "  let v = Card(view(",
    "  let v = [view(",
    "  let mut v = tensor<str>[4](\"x\")\n  v[0] = view(",
    "  let q = ",
    "  let mut v = \"x\"\n  let r = &mut v\n  *r = view(",
    "  let mut v = Card(\"x\", 1)\n  put(&mut v, ",
    "  let v = (",
    "  let v = Maybe::Some(view(",
    "  let v = id(",
    "  let v = ",
    "  let v = Deck(Card(view(",
    "  let c = Card(view(",
    "  let mut v = \"x\"\n  puts2(&mut v, ",
    "  let q = ",
    "  let q = view(",
    "  let mut v = Deck(Card(\"x\", 1), 2)\n  put(&mut v.top, ",
    "  let v = if n > 0 { view(",
    "  let v = match n { 3 => view(",
    "  let mut v = mkt(1).as_flat()\n  for i in 0..2 { v = "]
  let after = [
    ".as_flat()",
    ".as_flat())",
    ".as_flat()[1..5]",
    "",
    ".as_flat()), 1)",
    ".as_flat()), 1)",
    ".as_flat()), \"x\"]",
    ".as_flat())",
    ".as_flat()\n  let v = |i| q[i] as i64",
    ".as_flat())",
    ".as_flat())",
    ".as_flat(), 1)",
    ".as_flat()))",
    ".as_flat())",
    ".as_flat()",
    ".as_flat()), 1), 2)",
    ".as_flat()), 1)\n  let v = &c",
    ".as_flat())",
    ".as_flat()\n  let g = |i| sum(q) + i\n  let v = |i| g(i)",
    ".as_flat())\n  let v = &q",
    ".as_flat())",
    ".as_flat()) } else { \"y\" }",
    ".as_flat()), _ => \"y\" }",
    ".as_flat() }"]
  let uses = [
    "  println(\"{v[1]}\")",
    "  println(\"{v}\")",
    "  println(\"{v[1]}\")",
    "  println(\"{v[1]}\")",
    "  println(\"{v.name}\")",
    "  show(&v)",
    "  println(\"{v[0]}\")",
    "  println(\"{v[0]}\")",
    "  println(\"{v(1)}\")",
    "  println(\"{v}\")",
    "  println(\"{v.name}\")",
    "  let (p, m) = v\n  println(\"{p[1]}\")",
    "  match v { Maybe::Some(t) => println(\"{t}\"), Maybe::None => {} }",
    "  println(\"{sum(v)}\")",
    "  let mut m = 0\n  for c in v { m += c as i64 }\n  println(\"{m}\")",
    "  show2(&v)",
    "  show(v)",
    "  println(\"{v}\")",
    "  println(\"{v(1)}\")",
    "  shows(v)",
    "  show2(&v)",
    "  println(\"{v}\")",
    "  println(\"{v}\")",
    "  println(\"{sum(v)}\")"]
  // What owns the memory, and its name.
  let owner = [
    "  let mut b = mkt(65)",
    "  let mut k = Keep(mkt(65), 1)",
    "  let mut b = sb_new()\n  sb_push_str(&mut b, \"hello\")"]
  let called = ["b", "k.t", "b.data"]
  // How it is freed. The first `renews[o]` of each leave the owner with new memory.
  let first = [0, 13, 31]
  let last = [13, 31, 36]
  let renews = [6, 25, 35]
  let kill = [
    "  b = mkt(66)",
    "  if n > 0 { b = mkt(66) }",
    "  let y = n > 0 && { b = mkt(66); true }",
    "  let y = add(1, { b = mkt(66); 1 })",
    "  for i in 0..2 { b = mkt(66) }",
    "  renew(&mut b)",
    "  let y = eat(b)",
    "  drop(b)",
    "  let _ = b",
    "  if true { let c = b; println(\"{c[0]}\") }",
    "  if true { let c = |i| b[i] as i64; println(\"{c(0)}\") }",
    "  let (c, d) = (mkt(1), b)\n  println(\"{eat(d)}\")",
    "  let c = Keep(b, 1)\n  println(\"{eatk(c)}\")",
    "  k.t = mkt(66)",
    "  reset(&mut k)",
    "  reset2(&mut k)",
    "  let y = reset_if(&mut k, n)",
    "  k = Keep(mkt(66), 2)",
    "  let w = &mut k\n  w.t = mkt(66)",
    "  let w = &mut k\n  reset(w)",
    "  let w = &mut k\n  *w = Keep(mkt(66), 2)",
    "  let w = Hold(&mut k)\n  by_hold(&w)",
    "  by_held(Hold(&mut k))",
    "  let mut z = Keep(mkt(1), 1)\n  trade(&mut z, &mut k)",
    "  renew(&mut k.t)",
    "  let y = [reset_if(&mut k, n), 2]",
    "  let y = eat(k.t)",
    "  let y = eatk(k)",
    "  drop(k)",
    "  let g = |i| { reset(&mut k); i }\n  println(\"{g(1)}\")",
    "  let c = k\n  println(\"{eatk(c)}\")",
    "  more(&mut b)",
    "  b = sb_new()",
    "  b.data = tensor<u8>[4](66)",
    "  let y = n > 0 || { more(&mut b); true }\n  if n > 0 { more(&mut b) }",
    "  let g = |i| { more(&mut b); i }\n  println(\"{g(1)}\")"]
  for o in 0..3 {
    let own = owner[o]
    let nm = called[o]
    for h in 0..before.len {
      let hold1 = before[h]
      let hold2 = after[h]
      let used = uses[h]
      for k in (first[o] as usize)..(last[o] as usize) {
        // `&k.t` still leads to the new memory after `k.t` gets a new value.
        if h == 3 && (k == 13 || k == 33) { continue }
        let free = kill[k]
        start("refused", "after", o, k, h)
        println("{own}\n{hold1}{nm}{hold2}\n{free}\n{used}")
        stop()
        start("accepted", "before", o, k, h)
        println("{own}\n{hold1}{nm}{hold2}\n{used}\n{free}")
        stop()
        if (k as i64) < renews[o] {
          start("accepted", "again", o, k, h)
          println("{own}\n{hold1}{nm}{hold2}\n{used}\n{free}\n{hold1}{nm}{hold2}\n{used}")
          stop()
        }
      }
      start("refused", "block", o, 0, h)
      println("  let v = {{\n{own}\n{hold1}{nm}{hold2}\n  v }}\n{used}")
      stop()
    }
  }
  0
}
