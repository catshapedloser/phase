// prints: 6 a3b2c1
fn txt(s: &[u8]) -> str { bytes_to_str(s, s.len) }
struct Enc { src: &[u8], out: &mut StrBuf }
fn run(e: Enc) -> usize {
  let s = e.src
  let mut i = 0 as usize
  while i < s.len {
    let mut j = i
    while j < s.len && s[j] == s[i] { j += 1 }
    sb_push(e.out, s[i]); sb_push_int(e.out, (j - i) as i64)
    i = j
  }
  s.len
}
fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "aaabbc")
  let mut o = sb_new()
  let n = run(Enc(b.data.as_flat()[0..b.n], &mut o))
  let s = txt(o.data.as_flat()[0..o.n])
  println("{n} {s}")
  0
}
