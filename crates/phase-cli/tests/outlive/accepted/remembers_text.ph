// prints: eva 3
struct Log { out: &mut StrBuf, last: str }
fn note(l: &mut Log, msg: str) { l.last = msg; sb_push_str(l.out, msg) }
fn main() -> i32 { let mut o = sb_new(); let mut l = Log(&mut o, ""); note(&mut l, "eva"); println("{l.last} {o.n}"); 0 }
