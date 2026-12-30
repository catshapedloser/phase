// prints: 8
struct Out { src: &[u8], out: &mut StrBuf, at: usize }
fn main() -> i32 {
  let mut text = sb_new()
  sb_push_str(&mut text, "a<b>c")
  let mut o = sb_new()
  let mut w = Out(text.data.as_flat()[0..text.n], &mut o, 0)
  let s = w.src
  while w.at < s.len {
    if s[w.at] == 60 { sb_push_str(w.out, "&lt;") } else { sb_push(w.out, s[w.at]) }
    w.at += 1
  }
  println("{o.n}")
  0
}
