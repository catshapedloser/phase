// prints: 65
struct P { src: &[u8], out: &mut StrBuf }
fn main() -> i32 { let t = tensor<u8>[4](65); let mut o = sb_new(); let p = P(t.as_flat(), &mut o); let s = p.src; sb_push(p.out, 10); println("{s[0]}"); 0 }
