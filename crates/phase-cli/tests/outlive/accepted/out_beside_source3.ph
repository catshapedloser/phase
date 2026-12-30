// prints: 65
struct P { src: &[u8], out: &mut StrBuf }
struct C { p: P, n: i64 }
fn both(c: &mut C) -> u8 { let s = c.p.src; sb_push(c.p.out, 10); s[0] }
fn main() -> i32 { let t = tensor<u8>[4](65); let mut o = sb_new(); let mut c = C(P(t.as_flat(), &mut o), 1); println("{both(&mut c)}"); 0 }
