// prints: 5 1
enum Opt { Nope, Some(tensor<u8>[0]) }
struct Cache { hit: Opt, n: i64 }
fn main() -> i32 { let mut c = Cache(Opt::Nope, 0); c.hit = Opt::Some(tensor<u8>[8](5)); c.n += 1; let h = c.hit; match h { Opt::Some(t) => println("{t[2]} {c.n}"), Opt::Nope => println("miss") }; 0 }
