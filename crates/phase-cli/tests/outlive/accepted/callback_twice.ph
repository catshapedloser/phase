// prints: 6
fn run(b: &mut StrBuf, f: fn(&mut StrBuf)) { f(b); sb_push_str(b, "y"); f(b) }
fn main() -> i32 { let mut e = buf(); run(&mut e, |q: &mut StrBuf| { sb_push_str(q, "x") }); run(&mut e, |q: &mut StrBuf| { sb_push_str(q, "x") }); println("{e.n}"); 0 }
