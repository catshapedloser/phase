// prints: push ef|push cd|push ab
fn txt(s: &[u8]) -> str { bytes_to_str(s, s.len) }
struct P { src: &[u8], at: usize, out: &mut StrBuf }
fn word(p: &mut P) -> str { let from = p.at; while p.at < p.src.len && p.src[p.at] > 45 { p.at += 1 }; let to = p.at; p.at += 1; txt(p.src[from..to]) }
fn emit(p: &mut P, op: str, arg: str) { sb_push_str(p.out, op); sb_push(p.out, 32); sb_push_str(p.out, arg); sb_push(p.out, 10) }
fn expr(p: &mut P) {
  let name = word(p)
  if p.at < p.src.len { expr(p) }
  emit(p, "push", name)
}
fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "ab+cd+ef")
  let mut o = sb_new()
  let mut p = P(b.data.as_flat()[0..b.n], 0, &mut o)
  expr(&mut p)
  let s = txt(o.data.as_flat()[0..o.n])
  println("{s}")
  0
}
