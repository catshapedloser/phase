// prints: 4
struct W { out: &mut StrBuf, name: str }
fn put(w: &mut W) { sb_push_str(w.out, w.name) }
fn main() -> i32 { let mut o = sb_new(); let mut w = W(&mut o, "ab"); put(&mut w); put(&mut w); println("{o.n}"); 0 }
