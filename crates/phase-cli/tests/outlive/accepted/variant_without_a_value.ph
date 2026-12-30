// prints: 7 0
enum Opt { Nope, Some(tensor<u8>[4]) }
fn mk(n: i64) -> Opt { if n > 0 { Opt::Some(tensor<u8>[4](7)) } else { Opt::Nope } }
fn f(n: i64) -> i64 { match mk(n) { Opt::Some(t) => t[1] as i64, Opt::Nope => 0 } }
fn main() -> i32 { println("{f(1)} {f(0)}"); let o = Opt::Nope; let mut p = o; p = mk(1); p = Opt::Nope; 0 }
