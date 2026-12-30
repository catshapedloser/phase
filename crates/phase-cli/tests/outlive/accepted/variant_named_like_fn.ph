// prints: 65|1
struct Keep { t: tensor<u8>[64], n: i64 }
enum Msg { Nope, Send(Keep) }
fn Send(k: Keep) -> i64 { k.n }
fn main() -> i32 { let k = Keep(tensor<u8>[64](65), 1); let s = k.t.as_flat(); let m = Msg::Send(k); println("{s[1]}"); match m { Msg::Send(s) => println("{s.n}"), Msg::Nope => {} }; 0 }
