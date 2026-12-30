// prints: 65
struct P { src: &[u8], out: &mut StrBuf }
fn emit(p: &mut P) { sb_push(p.out, 10) }
fn both(p: &mut P) -> u8 { let s = p.src; emit(p); s[0] }
fn main() -> i32 { let t = tensor<u8>[4](65); let mut o = sb_new(); let mut p = P(t.as_flat(), &mut o); println("{both(&mut p)}"); 0 }
