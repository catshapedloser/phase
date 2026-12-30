// prints: 1|2
struct P { src: &[u8], at: usize }
impl P { fn load(&mut self, s: &[u8]) { self.src = s; self.at = 0 } fn count(&mut self) -> i64 { let mut n = 0; while self.at < self.src.len { if self.src[self.at] == 32 { n += 1 }; self.at += 1 }; n } }
fn main() -> i32 { let mut b = sb_new(); let e: &[u8] = &[32]; let mut p = P(e, 0); let ls = ["a b", "c d e"]; for l in ls { sb_clear(&mut b); sb_push_str(&mut b, l); p.load(b.data.as_flat()[0..b.n]); println("{p.count()}") }; 0 }
